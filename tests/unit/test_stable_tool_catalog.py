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
        tools_path=str(ROOT / "configs" / "shared" / "tool-registry.yaml"),
        mcp_servers_path=str(ROOT / "configs" / "shared" / "runtime.defaults.yaml"),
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
        tools_path=str(ROOT / "configs" / "shared" / "tool-registry.yaml"),
        mcp_servers_path=str(ROOT / "configs" / "shared" / "runtime.defaults.yaml"),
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


def test_the_resident_payload_keeps_every_node_scoped_tool_reachable() -> None:
    """Capability is preserved by discovery, not by a wide payload (C8/C9).

    The payload is a starting kit: a node-scoped catalogue may name a tool the resident
    payload does not carry, and that is fine *only* because the search catalogue still
    offers it.  This is the assertion that used to require the resident payload to be a
    superset of every node-scoped catalogue -- the invariant that kept the payload at
    ~76 schemas.
    """

    for role, phases in (("web_asset_intelligence", WEB_PHASES), ("host_pentest", HOST_PHASES)):
        search_ids = _catalog_tool_ids(role, phases[0], stable=True)
        for phase in phases:
            node_ids = _catalog_tool_ids(role, phase, stable=False)
            missing = sorted(node_ids - search_ids)
            assert missing == [], f"{role}/{phase}: {missing} is not even searchable"


def test_the_resident_payload_is_a_bounded_starting_kit() -> None:
    """C8: the resident payload stays bounded, and every resident id is registered.

    The registry holds 100+ callable adapters; sending all of them costs the prompt tens
    of thousands of tokens before any context, so the payload carries the discovery/read
    layer plus the lane's workhorses and the rest is searched.
    """

    from netsec_control_plane.tool_capabilities import (
        RESIDENT_TOOL_CAP,
        build_agent_tool_catalog,
        resident_core_tool_ids,
    )

    for role in ("web_asset_intelligence", "host_pentest", "supervisor"):
        catalog = build_agent_tool_catalog(
            agent_role=role,
            current_phase="web_surface_assessment",
            tools_path=str(ROOT / "configs" / "shared" / "tool-registry.yaml"),
            mcp_servers_path=str(ROOT / "configs" / "shared" / "runtime.defaults.yaml"),
            max_tools=RESIDENT_TOOL_CAP,
            resident_core=True,
        )
        resident = {
            *(tool.tool_id for tool in catalog.bootstrap_tools),
            *(tool.tool_id for tool in catalog.callable_tools),
        }
        # Host keeps a 34-tool workhorse kit: required lane tools may bypass the
        # 32-slot catalog cap, while the long tail still goes through discovery.
        expected_cap = 34 if role == "host_pentest" else RESIDENT_TOOL_CAP
        assert len(resident) <= expected_cap, (role, len(resident))
        assert catalog.metrics["resident_tool_count"] == len(resident)
        # Discovery + read are always resident: the long tail is only reachable through
        # them.
        assert {"tool_search", "tool_detail", "tool_call", "resource_read"} <= resident
        # The payload is *not* the catalogue, and the catalogue is still counted.
        assert catalog.metrics["registry_tool_count"] >= len(resident)
        # A resident id that nobody registered would be a promise the payload cannot
        # keep, so the core list is checked against the catalogue, not assumed.
        known = {
            tool.tool_id
            for tool in (
                *catalog.bootstrap_tools,
                *catalog.callable_tools,
                *catalog.gated_tools,
            )
        }
        # "Registered" means the registry knows it -- on a host where the binary is
        # missing it lands in ``unavailable_tools`` instead of ``callable_tools``, and
        # that is a property of the machine, not of the core list.
        full = build_agent_tool_catalog(
            agent_role=role,
            current_phase="",
            tools_path=str(ROOT / "configs" / "shared" / "tool-registry.yaml"),
            mcp_servers_path=str(ROOT / "configs" / "shared" / "runtime.defaults.yaml"),
            max_tools=300,
            include_hidden=True,
        )
        registered = {
            tool.tool_id
            for tool in (
                *full.callable_tools,
                *full.gated_tools,
                *full.unavailable_tools,
                *full.available_unregistered,
            )
        }
        for tool_id in resident_core_tool_ids(role):
            assert tool_id in known or tool_id in registered, (role, tool_id)


def test_the_resident_payload_is_still_byte_identical_across_phases() -> None:
    """The cache-prefix property survives the smaller payload."""

    for role, phases in (("web_asset_intelligence", WEB_PHASES), ("host_pentest", HOST_PHASES)):
        payloads = set()
        for phase in phases:
            catalog = build_agent_tool_catalog(
                agent_role=role,
                current_phase=phase,
                tools_path=str(ROOT / "configs" / "shared" / "tool-registry.yaml"),
                mcp_servers_path=str(ROOT / "configs" / "shared" / "runtime.defaults.yaml"),
                max_tools=20,
                resident_core=True,
            )
            payloads.add(
                json.dumps(
                    [tool.tool_id for tool in catalog.callable_tools]
                    + [tool.tool_id for tool in catalog.bootstrap_tools],
                    ensure_ascii=False,
                )
            )
        assert len(payloads) == 1, role


def test_the_phase_reorders_the_catalogue_but_does_not_change_it() -> None:
    """The phase may decide *order*; it must not decide *what exists*.

    This replaces ``test_switch_off_keeps_the_node_scoped_default``, whose premise was that
    the node-scoped path narrows the catalogue -- i.e. that a phase can take tools away from
    the model.  That is the inversion the operator rejected (review 16 §7.20): a configured,
    runnable tool has to be reachable in every phase, and phase/role only tells the
    prioritizer what to put first.  The switch itself now only affects ordering, which is why
    the two fingerprints came out equal; deleting it is a separate cleanup.
    """

    phases = ("asset_discovery", "web_surface_assessment", "target_selection")
    offered: list[frozenset[str]] = []
    for phase in phases:
        catalog = build_agent_tool_catalog(
            agent_role="web_asset_intelligence",
            current_phase=phase,
            tools_path=str(ROOT / "configs" / "shared" / "tool-registry.yaml"),
            mcp_servers_path=str(ROOT / "configs" / "shared" / "runtime.defaults.yaml"),
            max_tools=300,
            include_hidden=True,
        )
        offered.append(
            frozenset(
                tool.tool_id
                for tool in (
                    *catalog.callable_tools,
                    *catalog.gated_tools,
                    *catalog.unavailable_tools,
                )
            )
        )
    assert len(set(offered)) == 1, [sorted(offered[0] ^ other) for other in offered[1:]]


def test_runtime_defaults_ship_the_switch_on() -> None:
    """The stabilised catalogue ships ON: it is the cache-prefix fix, and it is
    only safe because it is a strict superset of every node-scoped catalogue."""

    raw = yaml.safe_load((ROOT / "configs" / "shared" / "runtime.defaults.yaml").read_text(encoding="utf-8"))
    assert (raw.get("run") or {}).get("stable_tool_catalog") is True, (
        "run.stable_tool_catalog must default to true; the provider caches the "
        "tool schemas, so a node-scoped catalogue cold-starts every node change"
    )


def test_direct_payload_ignores_node_worker_kind_when_catalog_is_pinned() -> None:
    """A judge node must not shrink the run's cached direct-tool payload."""

    from netsec_legacy_v2_runtime.runner_helpers import _direct_model_tools

    catalog = build_agent_tool_catalog(
        agent_role="host_pentest",
        current_phase="web_surface_assessment",
        tools_path=str(ROOT / "configs" / "shared" / "tool-registry.yaml"),
        mcp_servers_path=str(ROOT / "configs" / "shared" / "runtime.defaults.yaml"),
        max_tools=32,
        resident_core=True,
    ).model_dump(mode="json")
    base = {
        "agent_role": "host_pentest",
        "node_phase": "web_surface_assessment",
        "tool_catalog": catalog,
        "resident_tool_core": True,
    }

    host = _direct_model_tools(envelope={**base, "worker_kind": "host_pentest"}, registry=None, cap=32)
    judge = _direct_model_tools(envelope={**base, "worker_kind": "evidence_judge"}, registry=None, cap=32)

    assert host == judge


def test_stable_bootstrap_reads_the_operator_mcp_store(tmp_path: Path) -> None:
    """The cached payload must use the operator-managed connector store.

    ``configs/shared/runtime.defaults.yaml`` ships only bootstrap server defaults; the
    approved/discovered tool schemas live in ``runtime/config/mcp-connectors.yaml``.
    A stable catalog that falls back to the immutable defaults silently deletes
    every approved external MCP tool even though the operator enabled it.
    """

    from netsec_legacy_v2_runtime.agent_worker_runner import _run_stable_bootstrap_catalog

    mcp_path = tmp_path / "mcp-connectors.yaml"
    mcp_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": "netsec.mcp_connectors/3",
                "servers": [
                    {
                        "server_id": "cve",
                        "enabled": True,
                        "transport": "stdio",
                        "command": ["bash", "run-mcp-connector.sh", "cve"],
                        "approval_status": "approved",
                    }
                ],
                "tools": [
                    {
                        "server_id": "cve",
                        "name": f"tool_{index}",
                        "title": f"CVE tool {index}",
                        "input_schema": {"type": "object", "properties": {}},
                    }
                    for index in range(40)
                ],
            }
        ),
        encoding="utf-8",
    )

    catalog = _run_stable_bootstrap_catalog(
        agent_role="host_pentest",
        tools_path=str(ROOT / "configs" / "shared" / "tool-registry.yaml"),
        mcp_servers_path=str(mcp_path),
    )

    assert catalog is not None
    assert catalog["metrics"]["external_mcp_tool_count"] == 40
    assert catalog["metrics"]["approved_external_mcp_tool_count"] == 40

    from netsec_legacy_v2_runtime.runner_helpers import _direct_model_tools

    direct_names = {
        str((tool.get("function") or {}).get("name") or "")
        for tool in _direct_model_tools(
            envelope={
                "agent_role": "host_pentest",
                "node_phase": "web_surface_assessment",
                "worker_kind": "host_pentest",
                "resident_tool_core": True,
                "tool_catalog": catalog,
            },
            cap=32,
        )
    }
    native_callable = {
        str(row.get("tool_id") or "")
        for row in catalog.get("callable_tools", [])
        if str(row.get("source") or "") != "external_mcp"
    }
    # ``agent_finish`` belongs only to a child Agent's lifecycle.  Keeping it
    # out of a root Host payload is deliberate: a root that calls it repeatedly
    # finishes a child lifecycle that does not exist.  Every other native
    # callable must still survive the MCP-heavy cap.
    assert "agent_finish" not in direct_names
    assert native_callable - {"agent_finish"} <= direct_names
    subagent_direct_names = {
        str((tool.get("function") or {}).get("name") or "")
        for tool in _direct_model_tools(
            envelope={
                "agent_role": "host_pentest",
                "node_phase": "web_surface_assessment",
                "worker_kind": "host_pentest",
                "resident_tool_core": True,
                "is_subagent": True,
                "tool_catalog": catalog,
            },
            cap=32,
        )
    }
    assert "agent_finish" in subagent_direct_names
    # Provider function names must satisfy strict identifier syntax, so the
    # canonical ``external_mcp:<server>:<tool>`` id is reversibly encoded on
    # the wire.
    assert any(name.startswith("external_mcp__cve__") for name in direct_names)
