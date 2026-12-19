"""The channel graph draws the relation the run actually recorded.

Measured 2026-09-19 against every engagement on the control-plane host: the dashboard's
``channel-graph`` returned **edges = 0 everywhere**, with up to 38 nodes.  The projection had
two edge rules and the data fed neither:

* ``channel -- chain`` when they share evidence refs: needs an attack chain, and only three of
  the engagements had any;
* ``agent -- channel``: the route never passes ``agent_summaries`` at all.

Meanwhile every channel node already carried ``correlation_group`` (37 channels in one group
on ``r11``, 27 on another) -- a relation the projection ignored.  These tests pin the group
hub that uses it, and that a group nobody shares adds no noise.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_control_plane.channel_graph import build_channel_graph  # noqa: E402


def _channel(channel_id: str, group: str) -> SimpleNamespace:
    return SimpleNamespace(
        channel_id=channel_id,
        label=f"http://dvwa.local/{channel_id}",
        target="http://dvwa.local/",
        status="open",
        verdict="unresolved",
        attempts=(),
        dominant_failure_mode="",
        correlation_group=group,
        difficulty=None,
        evidence_ref_ids=(),
    )


def test_channels_that_share_a_target_are_connected_through_one_hub() -> None:
    graph = build_channel_graph(
        channel_entries=(
            _channel("a", "192.168.78.1"),
            _channel("b", "192.168.78.1"),
            _channel("c", "192.168.78.1"),
        )
    )

    assert graph["node_count"] == 4, graph["nodes"]
    assert graph["edge_count"] == 3, graph["edges"]
    hub = [node for node in graph["nodes"] if node["kind"] == "group"]
    assert len(hub) == 1 and hub[0]["member_count"] == 3 and hub[0]["label"] == "192.168.78.1"
    assert {edge["kind"] for edge in graph["edges"]} == {"same_target"}
    assert {edge["target"] for edge in graph["edges"]} == {hub[0]["id"]}


def test_a_group_of_one_adds_no_hub_and_no_edge() -> None:
    """Non-vacuity in the other direction: a lone channel states no relationship."""

    graph = build_channel_graph(channel_entries=(_channel("only", "127.0.0.1"),))

    assert graph["node_count"] == 1 and graph["edge_count"] == 0, graph


def test_channels_without_a_group_are_left_alone() -> None:
    graph = build_channel_graph(
        channel_entries=(_channel("a", ""), _channel("b", ""), _channel("c", "same")),
    )

    assert graph["node_count"] == 3 and graph["edge_count"] == 0, graph


def test_a_chain_relation_still_uses_shared_evidence() -> None:
    """The rule that already existed keeps working (it is simply rarely fed)."""

    channel = _channel("a", "192.168.78.1")
    channel.evidence_ref_ids = ("ev_tool_1",)
    chain = SimpleNamespace(
        chain_id="chain-1",
        title="Login bypass",
        status="created",
        steps=(),
        current_step_id="",
        evidence_refs=("ev_tool_1",),
    )

    graph = build_channel_graph(channel_entries=(channel,), attack_chains=(chain,))

    assert graph["edge_count"] == 1, graph["edges"]
    assert graph["edges"][0]["kind"] == "evidence_link"
