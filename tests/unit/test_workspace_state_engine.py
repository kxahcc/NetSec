from netsec_control_plane.workspace_state import (
    CONFIRMED,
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


class _FakeRecord:
    """The subset of a judgement record the completion gate reads."""

    def __init__(
        self,
        *,
        status: str = "pending",
        accepted: bool = False,
        accepted_finding: bool = False,
        claim_kind: str = "",
        evidence_refs: tuple[str, ...] = (),
        missing: tuple[str, ...] = (),
    ) -> None:
        self.status = status
        self.accepted = accepted
        self.accepted_finding = accepted_finding
        self.claim_kind = claim_kind
        self.accepted_finding_gap = ""
        self.evidence_refs = evidence_refs
        self.missing = missing
        self.target = ""
        self.reason = ""
        self.source = ""


class _FakeLedger:
    def __init__(self, records: dict) -> None:
        self.records = records

    def record_for_claim(self, claim_id):
        return self.records.get(str(claim_id or "").strip())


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


def test_check_completion_needs_a_verdict_not_a_depth():
    """The gate used to demand a class depth; it now demands a verdict.

    A channel object saying ``confirmed`` with a deep ``validation_depth`` is
    bookkeeping -- the judge's accepted, target-bound finding is the thing that
    closes it.  Without a ledger record the channel is a blind spot and is named
    as such (``no_verdict``), whatever the channel object claims.
    """

    state = _state()
    ready, blockers = check_completion(state, DEFS)
    assert ready is False
    assert {blocker["channel_id"] for blocker in blockers} == {"sqli", "rce"}
    assert {blocker["reason"] for blocker in blockers} == {"no_verdict"}
    assert all(blocker["missing"] == ["verdict"] for blocker in blockers)

    state.channels["sqli"].status = CONFIRMED
    state.channels["sqli"].validation_depth = VALIDATION_L4_CONTROL
    state.channels["rce"].status = CONFIRMED
    state.channels["rce"].validation_depth = VALIDATION_L5_IMPACT
    state.channels["sqli"].evidence_refs = ["ev_sqli"]
    state.channels["rce"].evidence_refs = ["ev_rce"]
    # Status + depth + evidence on the channel object are still not a verdict.
    ready, blockers = check_completion(state, DEFS)
    assert ready is False and {blocker["reason"] for blocker in blockers} == {"no_verdict"}

    ledger = _FakeLedger(
        {
            "sqli": _FakeRecord(status="accepted", accepted=True, accepted_finding=True),
            "rce": _FakeRecord(status="accepted", accepted=True, accepted_finding=True),
        }
    )
    ready, blockers = check_completion(state, DEFS, ledger=ledger)
    assert ready is True and blockers == ()


def test_accepted_coverage_claim_closes_target_review_without_inventing_a_finding():
    state = WorkspaceState(
        engagement_id="eng_coverage",
        phase="validation",
        channels={
            "target_review": Channel(
                channel_id="target_review",
                category="target_review",
            )
        },
    )
    ledger = _FakeLedger(
        {
            "target_review": _FakeRecord(
                status="accepted",
                accepted=True,
                claim_kind="coverage",
                evidence_refs=("ev-review",),
            )
        }
    )

    ready, blockers = check_completion(state, DEFS, ledger=ledger)
    terminal = channel_terminal_states(state, DEFS, ledger=ledger)

    assert ready is True, blockers
    assert blockers == ()
    assert terminal["confirmed"] == 0
    assert terminal["covered"] == 1
    assert terminal["channels"][0]["terminal_state"] == "covered"


def test_completion_advisory_can_be_scoped_to_objective_categories():
    state = _state()
    ledger = _FakeLedger(
        {
            "sqli": _FakeRecord(status="accepted", accepted=True, accepted_finding=True),
        }
    )

    unscoped = workspace_completion_advisory_from_state(state, DEFS, ledger=ledger)
    scoped = workspace_completion_advisory_from_state(
        state,
        DEFS,
        ledger=ledger,
        allowed_categories=frozenset({"sqli"}),
    )

    assert unscoped["ready"] is False
    assert {blocker["channel_id"] for blocker in unscoped["blockers"]} == {"rce"}
    assert scoped["ready"] is True
    assert scoped["blockers"] == []


def test_derived_l3_and_proof_refs_do_not_reopen_a_closed_channel():
    state = WorkspaceState(
        engagement_id="eng-derived-refs",
        phase="validation",
        channels={
            "work_order:sqli": Channel(
                channel_id="work_order:sqli",
                category="sqli",
                target="http://target.test/item?id=1",
                seed_source="work_order_refs",
            ),
            "candidate:sqli-proof": Channel(
                channel_id="candidate:sqli-proof",
                category="sqli",
                seed_source="l3_candidate_refs",
            ),
            "command_primitive:sqli-readback": Channel(
                channel_id="command_primitive:sqli-readback",
                category="sqli",
                seed_source="command_primitive_refs",
            ),
        },
    )
    ledger = _FakeLedger(
        {
            "work_order:sqli": _FakeRecord(
                status="accepted",
                accepted=True,
                accepted_finding=True,
                evidence_refs=("ev_tool_sqli",),
            )
        }
    )

    ready, blockers = check_completion(state, DEFS, ledger=ledger)
    terminal = channel_terminal_states(state, DEFS, ledger=ledger)

    assert ready is True, blockers
    assert blockers == ()
    assert terminal["channel_count"] == 1
    assert terminal["confirmed"] == 1
    assert terminal["channels"][0]["channel_id"] == "work_order:sqli"


def test_check_completion_blocks_empty_attack_surface():
    from netsec_control_plane.workspace_state import WorkspaceState

    ready, blockers = check_completion(WorkspaceState(engagement_id="eng_empty"), DEFS)
    assert ready is False
    assert any(blocker["channel_id"] == "coverage_empty" for blocker in blockers)


def test_host_target_obligations_are_completion_channels():
    """A terminal Host workboard must not collapse into ``coverage_empty``.

    r30 finished with accepted revision obligations, but the Workspace projection
    only read legacy channel-ref keys.  The report gate therefore saw zero
    channels even though the judgement ledger held target-bound findings.
    """

    obligation_id = "obligation:hypothesis:asm-hyp-candidate:sqli:rev-1"
    events = [
        {
            "event_type": "host.evidence.judged",
            "payload": {
                "host_run_id": "run-1",
                "obligations": {
                    obligation_id: {
                        "id": obligation_id,
                        "status": "accepted",
                        "claim_class": "sqli",
                        "target": "http://target.test/item?id=1",
                        "evidence_refs": ["ev-readback"],
                    }
                },
                "evidence_judgements": [
                    {
                        "claim_id": obligation_id,
                        "channel_id": obligation_id,
                        "status": "accepted",
                        "claim_kind": "hypothesis",
                        "class": "sqli",
                        "target": "http://target.test/item?id=1",
                        "evidence_shape": "readback",
                        "evidence_refs": ["ev-readback"],
                        "reason": "the backend row chosen by the payload was read back",
                    }
                ],
            },
        }
    ]

    advisory = workspace_completion_advisory("eng-host", events, DEFS)
    terminal = advisory["channel_terminal_states"]

    assert advisory["ready"] is True, advisory["blockers"]
    assert terminal["channel_count"] == 1
    assert terminal["confirmed"] == 1
    assert terminal["channels"][0]["channel_id"] == obligation_id


def test_check_completion_closes_a_refuted_channel_only_with_a_ledger_refutation():
    from netsec_control_plane.workspace_state import Channel, WorkspaceState, REFUTED

    state = WorkspaceState(engagement_id="eng_refute_no_evidence")
    state.channels["sqli"] = Channel(
        channel_id="sqli", category="sqli", status=REFUTED, evidence_refs=["ev:negative"]
    )
    # A refuted channel object without a ledger verdict is still a blind spot.
    ready, blockers = check_completion(state, DEFS)
    assert ready is False
    assert blockers[0]["channel_id"] == "sqli"
    assert blockers[0]["reason"] == "no_verdict"

    # The ledger's refutation (with its evidence) is what closes it.
    ready, blockers = check_completion(
        state,
        DEFS,
        ledger=_FakeLedger(
            {
                "sqli": _FakeRecord(
                    status="refuted", accepted=False, accepted_finding=False, evidence_refs=("ev:negative",)
                )
            }
        ),
    )
    assert ready is True and blockers == ()

    # ...and an evidence-less refutation cannot close anything.
    ready, blockers = check_completion(
        state,
        DEFS,
        ledger=_FakeLedger(
            {"sqli": _FakeRecord(status="refuted", accepted=False, accepted_finding=False)}
        ),
    )
    assert ready is False and blockers[0]["reason"] == "ledger_refuted"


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
    """No channel may stay in "found it" limbo -- and the verdict comes from the ledger.

    The terminal-state reading used to classify a channel from its own object
    (``status`` + ``validation_depth`` + a class -> depth table).  It is now a view
    over the judgement ledger: confirmed / refuted / unresolved, each with the
    reason (or the ``missing`` list) the ledger itself recorded.  A channel the
    ledger never judged is ``no_verdict``, whatever its object claims.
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

    ledger = _FakeLedger(
        {
            "confirmed_ok": _FakeRecord(
                status="accepted", accepted=True, accepted_finding=True, evidence_refs=("ev:sqli-1",)
            ),
            "refuted_ok": _FakeRecord(
                status="refuted", accepted=False, accepted_finding=False, evidence_refs=("ev:xss-negative",)
            ),
            "too_shallow": _FakeRecord(
                status="needs_evidence",
                accepted=False,
                accepted_finding=False,
                missing=("insufficient_evidence_shape",),
                evidence_refs=("ev:rce-1",),
            ),
        }
    )
    report = channel_terminal_states(state, DEFS, ledger=ledger)
    by_id = {row["channel_id"]: row for row in report["channels"]}

    assert by_id["confirmed_ok"]["terminal_state"] == "confirmed"
    assert by_id["confirmed_ok"]["terminal_reason"] == ""
    assert by_id["refuted_ok"]["terminal_state"] == "refuted"
    # A channel object saying "confirmed with evidence" is still not a verdict.
    assert by_id["confirmed_no_evidence"]["terminal_state"] == "unresolved"
    assert by_id["confirmed_no_evidence"]["terminal_reason"] == "no_verdict"
    assert by_id["confirmed_no_evidence"]["missing"] == ["verdict"]
    assert by_id["still_candidate"]["terminal_state"] == "unresolved"
    assert by_id["still_candidate"]["terminal_reason"] == "no_verdict"
    assert by_id["too_shallow"]["terminal_state"] == "unresolved"
    assert by_id["too_shallow"]["terminal_reason"] == "ledger_needs_evidence"
    assert by_id["too_shallow"]["missing"] == ["insufficient_evidence_shape"]
    assert all("required_depth" not in row for row in report["channels"])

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
    """The gate no longer consults the class or the depth table at all.

    Previously an ``unclassified`` channel inherited the profile default
    (``l4_control``) -- a demand a web-led lane cannot satisfy, so nothing could
    close.  The gate now asks one question: does the ledger hold a verdict for
    this channel, and if not, what is missing.  A hostile depth table must not
    change the answer, and the class gap stays a *reading*
    (``channels_without_class``), never a requirement.
    """

    state = WorkspaceState(
        engagement_id="eng_1",
        phase="validation",
        coverage_depth="standard",
        channels={"wo_unknown": Channel(channel_id="wo_unknown", category="unclassified")},
    )

    terminal = channel_terminal_states(state, DEFS)["channels"][0]
    # No verdict in the ledger: the channel is a blind spot with a named gap, and
    # the class gap is counted separately rather than turned into a requirement.
    assert terminal["terminal_state"] == "unresolved"
    assert terminal["terminal_reason"] == "no_verdict"
    assert terminal["missing"] == ["verdict"]
    assert "required_depth" not in terminal
    assert channel_terminal_states(state, DEFS)["channels_without_class"] == 1

    # The completion gate no longer speaks about classes or depths at all: with
    # no verdict the channel is a blind spot, and a hostile depth table changes
    # nothing about that answer.
    hostile = {
        "coverage_depths": {"standard": {"default": "l5_impact"}},
        "default_coverage_depth": "standard",
    }
    ready, blockers = check_completion(state, DEFS)
    assert ready is False
    assert [row["reason"] for row in blockers] == ["no_verdict"]
    assert check_completion(state, DEFS) == check_completion(state, hostile)

    # The verdict is what closes it -- an accepted, target-bound finding.
    ready, blockers = check_completion(
        state,
        DEFS,
        ledger=_FakeLedger(
            {
                "wo_unknown": _FakeRecord(
                    status="accepted", accepted=True, accepted_finding=True
                )
            }
        ),
    )
    assert ready is True and blockers == ()


def test_the_shipped_host_state_machine_has_no_depth_table() -> None:
    """The shipped config must not carry a class -> depth table any more.

    Reading it is what made an unknown class inherit ``l4_control``; the config
    itself is now the place that would silently restore that behaviour, so the
    shipped file is asserted directly.
    """

    from pathlib import Path

    from netsec_control_plane.workspace_state_engine import load_definitions

    definitions = load_definitions(
        Path(__file__).resolve().parents[2] / "configs" / "host-state-machine.yaml"
    )
    assert "coverage_depths" not in definitions
    assert "default_coverage_depth" not in definitions
