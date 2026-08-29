from netsec_control_plane.workspace_state import (
    CANDIDATE,
    CONFIRMED,
    DEGRADED,
    REFUTED,
    Channel,
    WorkspaceState,
    apply_channel_transition,
    check_completion,
    normalize_channel_update,
    normalize_status,
    validate_transition,
)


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
