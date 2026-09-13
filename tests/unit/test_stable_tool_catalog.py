"""Cache invariant: one run must send byte-identical tool schemas.

The provider bills a prompt as cached only for the byte prefix that matches a
previous request, and that prefix includes the tool schemas.  The catalogue
used to be node-scoped, so every node advance changed the tool bytes and cost a
cold start (measured: cross-claim turn-1 prompt-cache hits fell back to
~13.7k).  ``run.stable_tool_catalog`` switches the catalogue to the role's
phase union with phase-independent ordering.

These tests pin both halves of the contract:

* switch ON  -> every phase of a role renders the same tool bytes;
* switch OFF -> the shipping default is untouched and remains node-scoped.
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from netsec_control_plane.tool_capabilities import build_agent_tool_catalog

ROOT = Path(__file__).resolve().parents[2]

WEB_PHASES = (
    "asset_discovery",
    "scope_confirmation",
    "asset_review",
    "web_surface_assessment",
    "web_surface_coverage",
)
HOST_PHASES = ("host_run_start", "host_pentest_running", "host_run_review")


def _catalog_fingerprint(role: str, phase: str, *, stable: bool) -> str:
    catalog = build_agent_tool_catalog(
        agent_role=role,
        current_phase=phase,
        tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        mcp_servers_path=str(ROOT / "configs" / "runtime.defaults.yaml"),
        stable_tool_catalog=stable,
    )
    payload = [
        {
            "tool_id": tool.tool_id,
            "binary": tool.binary,
            "availability": tool.availability,
            "callable": tool.callable,
            "input_schema": tool.input_schema,
        }
        for tool in (
            *catalog.callable_tools,
            *catalog.gated_tools,
            *catalog.unavailable_tools,
        )
    ]
    return json.dumps(payload, ensure_ascii=False, sort_keys=True)


def _catalog_tool_ids(role: str, phase: str, *, stable: bool) -> set[str]:
    catalog = build_agent_tool_catalog(
        agent_role=role,
        current_phase=phase,
        tools_path=str(ROOT / "configs" / "tool-registry.yaml"),
        mcp_servers_path=str(ROOT / "configs" / "runtime.defaults.yaml"),
        stable_tool_catalog=stable,
    )
    return {tool.tool_id for tool in catalog.callable_tools}


def test_stable_catalog_is_byte_identical_across_every_phase() -> None:
    for role, phases in (("web_asset_intelligence", WEB_PHASES), ("host_pentest", HOST_PHASES)):
        fingerprints = {phase: _catalog_fingerprint(role, phase, stable=True) for phase in phases}
        unique = set(fingerprints.values())
        assert len(unique) == 1, (
            f"{role} still renders phase-dependent tool schemas: "
            f"{ {phase: fp[:12] for phase, fp in fingerprints.items()} }"
        )


def test_stable_catalog_does_not_drop_any_node_scoped_tool() -> None:
    """Stabilising must be a union: no node may lose a tool it used to see."""

    for role, phases in (("web_asset_intelligence", WEB_PHASES), ("host_pentest", HOST_PHASES)):
        stable_ids = _catalog_tool_ids(role, phases[0], stable=True)
        for phase in phases:
            node_ids = _catalog_tool_ids(role, phase, stable=False)
            missing = sorted(node_ids - stable_ids)
            assert missing == [], f"{role}/{phase} lost {missing} in the stable catalogue"


def test_switch_off_keeps_the_node_scoped_default() -> None:
    """The default path must stay node-scoped, i.e. the switch really gates it."""

    stable = _catalog_fingerprint("web_asset_intelligence", "asset_discovery", stable=True)
    default = _catalog_fingerprint("web_asset_intelligence", "asset_discovery", stable=False)
    assert stable != default, "stable_tool_catalog=False must not silently enable the stable catalogue"


def test_runtime_defaults_ship_the_switch_on() -> None:
    """The stabilised catalogue ships ON: it is the cache-prefix fix, and it is
    only safe because it is a strict superset of every node-scoped catalogue."""

    raw = yaml.safe_load((ROOT / "configs" / "runtime.defaults.yaml").read_text(encoding="utf-8"))
    assert (raw.get("run") or {}).get("stable_tool_catalog") is True, (
        "run.stable_tool_catalog must default to true; the provider caches the "
        "tool schemas, so a node-scoped catalogue cold-starts every node change"
    )
