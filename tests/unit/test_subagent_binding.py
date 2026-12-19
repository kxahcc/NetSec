"""Subagents as obligation twins, and the claim reading F55 could not get (C24/C25).

F55 (r11) was left undiagnosed: subagent tasks sat ``ready`` for 60-80 seconds with a
matching owner and worker kind, and nothing could say whether a worker tried and a filter
skipped it, or whether no worker was ever offered the task.  These tests pin the reading
that separates those states, and the obligation binding that makes a child's verdict
answerable against the ledger entry it was meant to move.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "packages" / "contracts", ROOT / "services" / "control_plane", ROOT):
    sys.path.insert(0, str(_path))

from netsec_control_plane.subagent_binding import (  # noqa: E402
    bind_subagent_to_obligation,
    obligation_id_for_channel,
    summarize_subagent_binding,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _spawn(task_id: str, *, bound_ids: tuple[str, ...] = (), binding: str = "") -> _Event:
    return _Event(
        "agent_runtime.task_created",
        {
            "task": {
                "task_id": task_id,
                "worker_kind": "safe_validation",
                "metadata": {
                    "source": "agent_spawn",
                    "spawn_reason": "model_delegation",
                    "spawned_by": "parent-agent",
                    "obligation_ids": list(bound_ids),
                    "obligation_binding": binding,
                },
            }
        },
    )


def test_a_channel_identity_is_the_obligation_identity() -> None:
    channel = {"url": "http://target/item?id=1", "category": "sqli"}
    obligation = obligation_id_for_channel(channel)
    assert obligation
    # The same channel seen again is the same identity (one unit, one class).
    assert obligation_id_for_channel(dict(channel)) == obligation
    # Without a unit or a class there is no identity, and the caller is told so.
    assert obligation_id_for_channel({"url": "http://target/item", "category": ""}) == ""
    assert obligation_id_for_channel({"category": "sqli"}) == ""


def test_the_binding_says_ledger_or_not_in_ledger() -> None:
    channel = {"url": "http://target/item", "category": "sqli"}
    ledger_like = type("Ledger", (), {"records": {obligation_id_for_channel(channel): object()}})()
    bound = bind_subagent_to_obligation(channel, ledger=ledger_like)
    assert bound["obligation_binding"] == "ledger"
    assert bound["obligation_ids"] == [obligation_id_for_channel(channel)]

    unbound = bind_subagent_to_obligation(channel, ledger=type("L", (), {"records": {}})())
    assert unbound["obligation_binding"] == "not_in_ledger"
    assert unbound["obligation_ids"] == []
    assert unbound["obligation_id_candidate"] == obligation_id_for_channel(channel)

    missing = bind_subagent_to_obligation({"category": "sqli"}, ledger=ledger_like)
    assert missing["obligation_binding"] == "no_unit_or_class"


def test_the_three_claim_states_are_counted_separately() -> None:
    events = (
        _spawn("task.claimed", bound_ids=("obligation:x",), binding="ledger"),
        _Event("agent_runtime.task_claimed", {"task_id": "task.claimed"}),
        _spawn("task.missed", bound_ids=("obligation:y",), binding="ledger"),
        _Event("agent_runtime.task_claim_missed", {"task_id": "task.missed", "reason": "no_free_slot"}),
        _spawn("task.blind", bound_ids=("obligation:z",), binding="ledger"),
    )
    readout = summarize_subagent_binding(events)
    assert readout["subagent_spawned_count"] == 3
    assert readout["subagent_obligation_bound_count"] == 3
    assert readout["subagent_never_claimed_count"] == 2
    assert readout["subagent_claim_missed_count"] == 1
    # Only the task with neither a lease nor a claim-missed record is the blind spot.
    assert readout["subagent_claim_blind_spot_count"] == 1
    assert readout["subagent_claim_blind_spot_ids"] == ("task.blind",)


def test_an_unbound_child_is_counted_and_named() -> None:
    events = (
        _spawn("task.unbound", binding="not_in_ledger"),
        _Event("agent_runtime.task_claimed", {"task_id": "task.unbound"}),
    )
    readout = summarize_subagent_binding(events)
    assert readout["subagent_obligation_bound_count"] == 0
    assert readout["subagent_obligation_unbound_count"] == 1
    assert readout["subagent_obligation_bindings"] == ("not_in_ledger",)


def test_a_model_subagent_is_rebound_from_its_assigned_channel(monkeypatch) -> None:
    from netsec_control_plane import obligation_runtime

    channel = {"url": "http://target/item", "category": "sqli"}
    obligation = obligation_id_for_channel(channel)
    event = _Event(
        "agent_runtime.task_created",
        {
            "task": {
                "task_id": "task.old-fanout",
                "worker_kind": "safe_validation",
                "metadata": {
                    "source": "agent_spawn",
                    "spawn_reason": "model_delegation",
                    "spawned_by": "parent-agent",
                    "parent_context": {"assigned_channel": channel},
                },
            }
        },
    )
    fake_ledger = SimpleNamespace(
        records={obligation: SimpleNamespace(obligation_id=obligation, status="pending")}
    )
    monkeypatch.setattr(
        obligation_runtime,
        "obligation_ledger_from_events",
        lambda events: fake_ledger,
    )

    readout = summarize_subagent_binding((event,))

    assert readout["subagent_obligation_bound_count"] == 1
    assert readout["subagent_obligation_unbound_count"] == 0
    assert readout["subagent_obligation_bindings"] == ("ledger_replay",)


def test_a_child_that_finished_without_moving_its_obligation_is_a_named_gap() -> None:
    """C24: the verdict has to write back to the obligation it was spawned for."""

    channel = {"url": "http://target/item", "category": "sqli"}
    obligation = obligation_id_for_channel(channel)
    events = (_spawn("task.bound", bound_ids=(obligation,), binding="ledger"),)
    readout = summarize_subagent_binding(events)
    assert readout["subagent_obligation_terminal_count"] == 0
    assert readout["subagent_writeback_gap"] == (obligation,)


def test_a_role_is_a_domain_and_a_lane_not_a_tool_whitelist() -> None:
    """C23: adding a division is adding a role; the graph is untouched."""

    from netsec_control_plane.obligation_runtime import prove_lane_for
    from netsec_control_plane.role_registry import (
        ROLES,
        AgentRole,
        capability_surface,
        extension_points,
        role_for_domain,
    )

    # The shipped divisions route, and each carries what it is equipped to prove.
    for domain in ("recon", "web", "host"):
        role = role_for_domain(domain)
        assert role is not None and role.node_id
        assert capability_surface(domain)
        assert prove_lane_for(domain)["gap"] == ""
    # A domain the design names but that has no lane yet keeps its named gap.
    assert "whitebox" in extension_points()
    assert prove_lane_for("whitebox")["gap"] == "lane_not_built_for_domain:whitebox"
    # Adding an entry is the whole change: the routing follows without touching the graph.
    added = "supply_chain"
    ROLES[added] = AgentRole(
        domain=added,
        lane=added,
        node_id="host_pentest",
        capability_surface="Supply-chain proof: who built this artifact and what it pulls in.",
        evidence_owner=f"lane:{added}",
    )
    try:
        plan = prove_lane_for(added)
        assert plan["gap"] == "" and plan["lane"] == added
        assert added not in extension_points()
    finally:
        ROLES.pop(added, None)
