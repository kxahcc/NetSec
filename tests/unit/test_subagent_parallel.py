from netsec_control_plane.workspace_state import CANDIDATE, Channel, WorkspaceState
from netsec_control_plane.subagent_parallel import merge_subagent_results, partition_channels, run_subagent_batch


def _state():
    return WorkspaceState(engagement_id="eng_1", channels={
        "sqli": Channel(channel_id="sqli", category="sqli", status=CANDIDATE),
        "xss": Channel(channel_id="xss", category="xss", status=CANDIDATE),
        "done": Channel(channel_id="done", category="sqli", status="confirmed"),
    })


def test_partition_channels_excludes_terminal():
    groups = partition_channels(_state())
    assert dict(groups) == {"sqli": ("sqli",), "xss": ("xss",)}


def test_run_subagent_batch_parallel():
    groups = (("sqli", ("sqli",)), ("xss", ("xss",)))
    results = run_subagent_batch(groups, lambda category, ids: [{"event_type": "workspace.channel_updated", "payload": {"channel_id": ids[0]}}])
    assert len(results) == 2


def test_merge_subagent_results_writes_journal():
    state = _state()
    state = merge_subagent_results(state, [{"event_type": "workspace.channel_updated", "payload": {"channel_id": "sqli"}}])
    assert state.journal[-1]["payload"]["channel_id"] == "sqli"
