from netsec_control_plane.workspace_state import (
    CANDIDATE,
    CONFIRMED,
    DEGRADED,
    REFUTED,
    Channel,
    WorkspaceState,
    apply_channel_transition,
    apply_legacy_event_refs,
    check_completion,
    normalize_channel_update,
    normalize_status,
    validate_transition,
)


def test_a_telling_id_does_not_classify_itself():
    """The category must never come from the id text.

    ``work_order:wo-info-disclosure-root-redirect`` used to be classified as
    ``open_redirect`` because the word appears in the id, and
    ``work_order:apache-cve-pending`` as ``info_disclosure`` -- a name deciding a
    class, which then decided the required validation depth.  An id with no
    structured declaration stays ``unclassified`` now.
    """

    names = (
        "work_order:wo-info-disclosure-root-redirect",
        "candidate:sqli",
        "candidate:observed-phpinfo",
        "work_order:apache-cve-pending",
        "candidate:public-setup-page",
    )
    for name in names:
        ws = apply_legacy_event_refs(
            WorkspaceState(engagement_id="eng_1"),
            {"payload": {"work_order_refs": [name]}},
        )
        assert ws.channels[name].category == "unclassified", name


def test_channel_category_comes_from_the_declared_object():
    ws = apply_legacy_event_refs(
        WorkspaceState(engagement_id="eng_1"),
        {
            "payload": {
                "work_order_refs": ["work_order:wo-1"],
                "metadata": {
                    "agent_work_orders": [
                        {
                            "id": "work_order:wo-1",
                            "channel_type": "sql_injection",
                            "channel_url": "http://host/login",
                        }
                    ]
                },
            }
        },
    )
    assert ws.channels["work_order:wo-1"].category == "sql_injection"
    assert ws.channels["work_order:wo-1"].target == "http://host/login"


def test_renaming_a_claim_cannot_change_its_class():
    """Rename invariance, stated as a property instead of a lookup table."""

    def seed(claim_id: str) -> str:
        state = apply_legacy_event_refs(
            WorkspaceState(engagement_id="eng_1"),
            {
                "payload": {
                    "work_order_refs": [claim_id],
                    "metadata": {
                        "agent_work_orders": [
                            {"id": claim_id, "channel_type": "open_redirect"}
                        ]
                    },
                }
            },
        )
        return state.channels[claim_id].category

    assert seed("work_order:wo-open_redirect") == seed("work_order:wo-7f3a91") == "open_redirect"


def _ch(channel_id, status=CANDIDATE, evidence_refs=()):
    return Channel(channel_id=channel_id, status=status, evidence_refs=list(evidence_refs))


# ---- status normalization --------------------------------------------------

def test_normalize_status_aliases():
    assert normalize_status("accepted") == CONFIRMED
    assert normalize_status("verified") == CONFIRMED
    assert normalize_status("rejected") == REFUTED
    assert normalize_status("downgraded") == DEGRADED
    assert normalize_status("candidate") == CANDIDATE
    assert normalize_status("bogus") is None


# ---- transitions -----------------------------------------------------------

def test_candidate_to_confirmed_requires_evidence():
    canonical, err = validate_transition(CANDIDATE, CONFIRMED, entity_kind="channel")
    assert canonical is None and err is not None

    canonical, err = validate_transition(
        CANDIDATE, CONFIRMED, entity_kind="channel", evidence_refs=["ev_1"]
    )
    assert canonical == CONFIRMED and err is None


def test_refuted_and_degraded_require_reason():
    _, err = validate_transition(CANDIDATE, REFUTED, entity_kind="channel")
    assert err is not None
    _, err = validate_transition(CANDIDATE, DEGRADED, entity_kind="channel")
    assert err is not None

    canonical, err = validate_transition(CANDIDATE, REFUTED, entity_kind="channel", reason="404")
    assert canonical == REFUTED and err is None


def test_terminal_cannot_move_forward_without_rollback():
    _, err = validate_transition(CONFIRMED, REFUTED, entity_kind="channel", reason="x")
    assert err is not None
    _, err = validate_transition(REFUTED, CONFIRMED, entity_kind="channel", evidence_refs=["ev_1"])
    assert err is not None


def test_unknown_status_rejected():
    _, err = validate_transition(CANDIDATE, "weird", entity_kind="channel")
    assert err is not None


def test_apply_channel_transition_returns_updated_channel():
    ch = _ch("c1")
    updated, err = apply_channel_transition(ch, CONFIRMED, evidence_refs=["ev_1"])
    assert err is None and updated.status == CONFIRMED and updated.evidence_refs == ["ev_1"]


# ---- completion invariant --------------------------------------------------

def test_completion_requires_all_channels_terminal():
    chans = {"a": _ch("a", CONFIRMED), "b": _ch("b", CANDIDATE)}
    ready, unadjudicated = check_completion(chans)
    assert ready is False and unadjudicated == ["b"]

    chans["b"] = _ch("b", REFUTED)
    ready, unadjudicated = check_completion(chans)
    assert ready is True and unadjudicated == []


# ---- contract parsing ------------------------------------------------------

def test_contract_flat_dict():
    norm, err = normalize_channel_update(
        {"channel_id": "c1", "status": "accepted", "evidence_refs": ["ev_1"]}
    )
    assert err is None and norm["status"] == CONFIRMED and norm["id"] == "c1"


def test_contract_wrapped_array():
    norm, err = normalize_channel_update(
        {"channel_updates": [{"channel_id": "c1", "status": "refuted", "reason": "404"}]}
    )
    assert err is None and norm["status"] == REFUTED


def test_contract_unknown_status_rejected():
    _, err = normalize_channel_update({"channel_id": "c1", "status": "nope"})
    assert err is not None


def test_contract_unknown_field_rejected():
    _, err = normalize_channel_update({"channel_id": "c1", "status": "confirmed", "evidence_refs": ["ev_1"], "bogus": 1})
    assert err is not None


def test_contract_missing_id_rejected():
    _, err = normalize_channel_update({"status": "confirmed", "evidence_refs": ["ev_1"]})
    assert err is not None


def test_workspace_state_smoke():
    ws = WorkspaceState(engagement_id="eng_1", channels={"c1": _ch("c1")})
    assert ws.engagement_id == "eng_1" and check_completion(ws.channels)[0] is False


def test_apply_event_replay_reconstructs_state():
    from netsec_control_plane.workspace_state import apply_event
    ws = WorkspaceState(engagement_id="eng_1", channels={"c1": Channel(channel_id="c1"), "c2": Channel(channel_id="c2")})
    events = [
        {"event_type": "tool.executed", "payload": {"tool_id": "curl"}},
        {"event_type": "channel.update", "payload": {"channel_id": "c1", "status": "accepted", "evidence_refs": ["ev_1"]}},
        {"event_type": "channel.update", "payload": {"channel_id": "c2", "status": "refuted", "reason": "404"}},
        {"event_type": "finding.promoted", "payload": {"finding_id": "f_1", "status": "confirmed", "evidence_refs": ["ev_1"]}},
    ]
    for e in events:
        ws = apply_event(ws, e)
    assert ws.channels["c1"].status == CONFIRMED
    assert ws.channels["c2"].status == REFUTED
    assert ws.findings["f_1"]["status"] == CONFIRMED
    assert len(ws.journal) == 4
    ready, _ = check_completion(ws.channels)
    assert ready is True


def test_apply_event_records_workspace_evidence():
    from netsec_control_plane.workspace_state import apply_event
    ws = WorkspaceState(engagement_id="eng_1")
    ws = apply_event(ws, {"event_type": "workspace.evidence_recorded", "payload": {"evidence_id": "ev_1", "tool_id": "curl", "summary": "ok"}})
    assert ws.evidence["ev_1"]["tool_id"] == "curl"


def test_apply_event_illegal_transition_is_not_applied():
    from netsec_control_plane.workspace_state import apply_event
    ws = WorkspaceState(engagement_id="eng_1", channels={"c1": Channel(channel_id="c1", status=CONFIRMED, evidence_refs=["ev_1"])})
    # terminal -> refuted is illegal forward move; must be ignored
    ws = apply_event(ws, {"event_type": "channel.update", "payload": {"channel_id": "c1", "status": "refuted", "reason": "x"}})
    assert ws.channels["c1"].status == CONFIRMED



def test_apply_event_new_channel_event_with_validation_depth():
    from netsec_control_plane.workspace_state import apply_event, VALIDATION_L4_CONTROL
    ws = WorkspaceState(engagement_id="eng_1", channels={"c1": Channel(channel_id="c1")})
    ws = apply_event(ws, {
        "event_type": "workspace.channel_updated",
        "payload": {
            "channel_id": "c1",
            "status": "confirmed",
            "validation_depth": "l4_control",
            "evidence_refs": ["ev_1"],
        },
    })
    assert ws.channels["c1"].status == CONFIRMED
    assert ws.channels["c1"].validation_depth == VALIDATION_L4_CONTROL


def test_apply_event_new_finding_event():
    from netsec_control_plane.workspace_state import apply_event, VALIDATION_L5_IMPACT
    ws = WorkspaceState(engagement_id="eng_1")
    ws = apply_event(ws, {
        "event_type": "workspace.finding_promoted",
        "payload": {
            "finding_id": "f1",
            "status": "confirmed",
            "validation_depth": "l5_impact",
            "evidence_refs": ["ev_1"],
        },
    })
    assert ws.findings["f1"]["status"] == CONFIRMED
    assert ws.findings["f1"]["validation_depth"] == VALIDATION_L5_IMPACT


def test_apply_event_finalized_sets_phase():
    from netsec_control_plane.workspace_state import apply_event
    ws = WorkspaceState(engagement_id="eng_1", phase="reporting")
    ws = apply_event(ws, {"event_type": "workspace.finalized", "payload": {}})
    assert ws.phase == "finalize"


def test_apply_event_seeds_new_candidate_channel():
    from netsec_control_plane.workspace_state import apply_event
    ws = WorkspaceState(engagement_id="eng_1")
    ws = apply_event(ws, {
        "event_type": "workspace.channel_updated",
        "payload": {"channel_id": "candidate:sql-module-sqli", "status": "candidate", "validation_depth": "evidence_only"},
    })
    assert ws.channels["candidate:sql-module-sqli"].status == CANDIDATE


def test_apply_legacy_event_refs_seeds_channels_and_depth():
    ws = WorkspaceState(engagement_id="eng_1")
    ws = apply_legacy_event_refs(ws, {
        "payload": {
            "attack_channels": [{"channel_id": "candidate:sql-login", "category": "sqli", "url": "/login"}],
            "l3_candidate_refs": ["l3:sql-login"],
            "command_primitive_refs": ["command:sql-login"],
        },
    })
    assert ws.channels["candidate:sql-login"].status == CANDIDATE
    assert ws.channels["l3:sql-login"].status == CANDIDATE
    assert ws.channels["command:sql-login"].status == CONFIRMED
    assert ws.channels["command:sql-login"].validation_depth == "command_primitive"
def test_a_ref_object_is_read_as_its_id_not_as_a_dict_repr() -> None:
    """r19 (2026-09-16): 25 of 32 channels had ids that were Python dict reprs.

    Producers write ref lists both ways (``["l3c_x"]`` and
    ``[{"id": "l3c_x", "type": "sql_injection"}]``); the projection stringified
    the object form, so nothing could match it to a declared class and the run
    reported ``channel_without_class 27/32``, ``hashed=98`` and nine
    proof-ref-resolved report rows.  One resolver, both readers.
    """

    from netsec_control_plane.claim_registry import ref_token
    from netsec_control_plane.workspace_state_engine import build_workspace_state_from_events
    from netsec_control_plane.workspace_state import _refs

    assert ref_token({"id": "l3c_x", "type": "sql_injection"}) == "l3c_x"
    assert ref_token({"ref": "cmd_prim_y"}) == "cmd_prim_y"
    assert ref_token("wo-1") == "wo-1"
    assert ref_token({"unrelated": "v"}) == ""
    assert _refs([{"id": "l3c_x", "type": "sql_injection"}, "wo-1"]) == ("l3c_x", "wo-1")

    state = build_workspace_state_from_events(
        "eng-ref-objects",
        (
            {
                "event_type": "agent_runtime.host_stage_tool_loop_progress",
                "payload": {
                    "task_id": "t1",
                    "l3_candidate_refs": [{"id": "l3c_x", "type": "sql_injection"}],
                    "l3_candidates": [{"id": "l3c_x", "type": "sql_injection"}],
                },
            },
        ),
    )
    assert "l3c_x" in state.channels
    assert "{" not in "".join(state.channels)
    assert state.channels["l3c_x"].category == "sql_injection"

