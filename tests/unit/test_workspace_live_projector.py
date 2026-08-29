from netsec_control_plane.workspace_live_projector import project_event


def _event(payload):
    return {"event_type": "agent_runtime.tool_loop_turn_recorded", "payload": payload}


def test_project_confirmed_proof_refs():
    events = project_event(_event({
        "metadata": {
            "l4_control_refs": ["l4_control:sqli-boolean"],
            "l5_impact_refs": ["l5_impact:sqli-union-data-disclosure"],
        },
        "evidence_ref_ids": ["ev_1"],
    }))
    types = {item["event_type"] for item in events}
    assert types == {"workspace.finding_promoted", "workspace.channel_updated"}
    finding = next(item for item in events if item["event_type"] == "workspace.finding_promoted")
    assert finding["payload"]["finding_id"] == "l4_control:sqli-boolean"
    assert finding["payload"]["validation_depth"] == "l4_control"


def test_project_candidate_refs_only_channels():
    events = project_event(_event({
        "metadata": {
            "candidate_finding_refs": ["candidate:sql-module-sqli"],
            "work_order_refs": ["work_order:wo-sqli-blind"],
        },
        "evidence_ref_ids": [],
    }))
    assert all(item["event_type"] == "workspace.channel_updated" for item in events)
    assert {item["payload"]["channel_id"] for item in events} == {
        "candidate:sql-module-sqli",
        "work_order:wo-sqli-blind",
    }


def test_ignores_non_source_event():
    assert project_event({"event_type": "host_run.completed", "payload": {}}) == ()


def test_skips_none_ref():
    events = project_event(_event({"metadata": {"l4_control_refs": ["none"]}, "evidence_ref_ids": []}))
    assert events == ()
