"""Subagent delegation belongs to the model, not to fixed Host validation nodes."""

from __future__ import annotations

from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon
from netsec_control_plane.route_engagements_agent_graph import _bounded_spawn_metadata


def test_daemon_has_no_fixed_node_fanout_trigger() -> None:
    assert not hasattr(AgentWorkerDaemon, "_dispatch_subagent_fanout")
    assert not hasattr(AgentWorkerDaemon, "_FANOUT_VALIDATION_NODES")


def test_spawn_metadata_is_kept_and_bounded() -> None:
    bounded = _bounded_spawn_metadata(
        {
            "spawn_reason": "coverage_fanout",
            "subagent_parallel_group": "sqli",
            "long": "x" * 5000,
            "nested": {"a": 1, "deep": {"b": {"c": {"d": 1}}}},
            "rows": [{"k": "v"}, "plain", 3][:12],
            "ignored_object": object(),
        }
    )
    assert bounded["spawn_reason"] == "coverage_fanout"
    assert bounded["subagent_parallel_group"] == "sqli"
    assert len(bounded["long"]) == 2000
    assert "ignored_object" not in bounded
    assert bounded["rows"][0] == {"k": "v"}
    assert bounded["nested"]["a"] == 1


def test_spawn_metadata_ignores_non_mappings() -> None:
    assert _bounded_spawn_metadata(None) == {}
    assert _bounded_spawn_metadata("nope") == {}
