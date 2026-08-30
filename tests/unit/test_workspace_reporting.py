from netsec_control_plane.workspace_state import WorkspaceState
from netsec_control_plane.workspace_reporting import report_findings_from_state


def test_report_findings_from_state_confirmed_only():
    state = WorkspaceState(engagement_id="eng_1", findings={
        "f1": {"status": "confirmed", "evidence_refs": ["ev_1"]},
        "f2": {"status": "candidate", "evidence_refs": []},
    })
    items = report_findings_from_state(state)
    assert len(items) == 1
    assert items[0]["finding_id"] == "f1"
    assert items[0]["evidence_ids"] == ["ev_1"]
