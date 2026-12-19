"""Every state key a graph declares has to exist in the state it actually runs on.

``validate_state_contract`` checks a spec against itself: a node that reads a key
nobody writes is caught.  It cannot catch the opposite shape -- a key the spec asks
for and the runtime state class does not carry -- and that is how the obligation
graph shipped with ``obligation_ledger``, ``selected_obligation_ids`` and
``current_obligation_id`` in its contract while the LangGraph state had none of
them.  A node writing those keys would have been dropped silently, and the graph
would have looked wired while carrying no obligation at all.

``external_state_inputs`` is the declared escape hatch: a key whose value arrives
from outside the graph (runtime configuration) needs no runtime state field.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_agent_framework.graph_spec import canonical_graph_spec  # noqa: E402
from netsec_agent_framework.langgraph_backend import NetSecV2GraphState  # noqa: E402


def _missing_keys() -> list[str]:
    spec = canonical_graph_spec()
    external = set((spec.metadata or {}).get("external_state_inputs") or {})
    carried = set(NetSecV2GraphState.__annotations__)
    return sorted(
        key
        for key in spec.state_contract
        if key not in carried and key not in external
    )


def test_every_declared_state_key_is_carried_by_the_runtime_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NETSEC_AGENT_GRAPH", raising=False)
    assert _missing_keys() == [], (
        "the methodology graph declares state keys the runtime state does not carry: "
        + ", ".join(_missing_keys())
    )

    monkeypatch.setenv("NETSEC_AGENT_GRAPH", "obligation")
    assert _missing_keys() == [], (
        "the obligation graph declares state keys the runtime state does not carry: "
        + ", ".join(_missing_keys())
    )


def test_the_check_is_not_vacuous(monkeypatch: pytest.MonkeyPatch) -> None:
    """A spec that declares an unknown key has to be caught (not just 'no keys')."""

    from netsec_agent_framework import obligation_graph_spec as module  # noqa: PLC0415

    original = module.build_obligation_graph_spec
    spec = original()
    spec.state_contract["a_key_no_runtime_carries"] = "test only"
    monkeypatch.setattr(module, "build_obligation_graph_spec", lambda: spec)
    monkeypatch.setenv("NETSEC_AGENT_GRAPH", "obligation")
    assert "a_key_no_runtime_carries" in _missing_keys()
