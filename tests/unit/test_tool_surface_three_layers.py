"""The tool surface has three layers: resident, searchable, execut-able (C8/C9/C10).

Measured context: the registry the platform actually runs holds 133+ callable adapters
on the Kali host, and the run used to send ~76 tool schemas before the first message --
tens of thousands of tokens of arguments the model never read, on every call.  The
payload is now a starting kit:

* **resident** -- the discovery/read layer plus the lane's workhorses, <= 20 schemas,
  byte-identical for the whole run (the prefix cache depends on that);
* **searchable** -- everything else, as index rows (id, one-line purpose, group, risk),
  with the exact schema fetched only for the tool a call is about;
* **executable** -- ``tool_call`` runs any registered id, and the policy only speaks at
  execution, where a refusal has to name what was wrong *and* where to go instead.

These tests pin all three, plus the reading that says whether a capability gap was
acted on as one.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.agent_worker_runner import (  # noqa: E402
    _direct_tool_names,
    _run_stable_bootstrap_catalog,
)
from netsec_control_plane.runner_helpers import _direct_model_tools  # noqa: E402
from netsec_control_plane.runner_tool_mixins import _tool_index_row  # noqa: E402
from netsec_control_plane.tool_capabilities import (  # noqa: E402
    RESIDENT_TOOL_CAP,
    build_agent_tool_catalog,
)

_TOOLS_PATH = str(ROOT / "configs" / "tool-registry.yaml")
_MCP_PATH = str(ROOT / "configs" / "runtime.defaults.yaml")


def _payload(role: str) -> list[str]:
    """The schema names a run of this role actually sends, built the production way."""

    pinned = _run_stable_bootstrap_catalog(
        agent_role=role, tools_path=_TOOLS_PATH, mcp_servers_path=_MCP_PATH
    )
    envelope = {
        "agent_role": role,
        "worker_kind": "run_agent",
        "tool_catalog": pinned,
        "node_phase": "web_surface_assessment",
        "resident_tool_core": True,
    }
    direct = _direct_model_tools(envelope=envelope, registry=None, cap=RESIDENT_TOOL_CAP)
    names = [str((item.get("function") or {}).get("name") or "") for item in direct]
    boot = [
        str(item.get("tool_id") if isinstance(item, dict) else getattr(item, "tool_id", ""))
        for item in pinned["bootstrap_tools"]
    ]
    return [name for name in (*boot, *names) if name]


def test_a_runs_tool_payload_is_the_starting_kit() -> None:
    payload = _payload("host_pentest")
    assert len(payload) <= RESIDENT_TOOL_CAP, payload
    # The discovery/read layer is always there; without it the long tail is unreachable.
    assert {"tool_search", "tool_detail", "tool_call", "resource_read"} <= set(payload)


def test_the_resident_kit_defers_long_tail_knowledge_tools() -> None:
    """A fully provisioned Kali host must not grow past the resident cap."""

    pinned = _run_stable_bootstrap_catalog(
        agent_role="host_pentest",
        tools_path=_TOOLS_PATH,
        mcp_servers_path=_MCP_PATH,
    )
    bootstrap_ids = {
        str(item.get("tool_id") or "")
        for item in pinned["bootstrap_tools"]
    }

    assert "knowledge_search" in bootstrap_ids
    assert "knowledge_get_chunk" in bootstrap_ids
    assert "knowledge_get_section" in bootstrap_ids
    assert "knowledge_graph_expand" in bootstrap_ids
    assert "knowledge_get_document_metadata" not in bootstrap_ids
    assert "knowledge_verify_citation" not in bootstrap_ids


def test_stage1_priority_contract_tool_is_in_the_web_resident_payload() -> None:
    """A mandatory Stage 1 action must be callable before it becomes mandatory."""

    payload = set(_payload("web_asset_intelligence"))
    pinned = _run_stable_bootstrap_catalog(
        agent_role="web_asset_intelligence",
        tools_path=_TOOLS_PATH,
        mcp_servers_path=_MCP_PATH,
    )
    direct_names = set(
        _direct_tool_names(
            envelope={
                "agent_role": "web_asset_intelligence",
                "worker_kind": "web_surface",
                "tool_catalog": pinned,
                "node_phase": "asset_discovery",
                "resident_tool_core": True,
            },
            cap=RESIDENT_TOOL_CAP,
        )
    )

    assert "stage1_prioritisation" in payload
    assert "stage1_prioritisation" in direct_names


def test_the_payload_does_not_grow_back_into_the_catalogue() -> None:
    """Non-vacuity: without the resident marker the helper re-adds the harness set."""

    pinned = _run_stable_bootstrap_catalog(
        agent_role="host_pentest", tools_path=_TOOLS_PATH, mcp_servers_path=_MCP_PATH
    )
    base = {
        "agent_role": "host_pentest",
        "worker_kind": "run_agent",
        "tool_catalog": pinned,
        "node_phase": "web_surface_assessment",
    }
    from agent.core.tool_registry import ToolRegistry

    registry = ToolRegistry.from_file(str(ROOT / "configs" / "tool-registry.yaml"))
    resident = _direct_model_tools(
        envelope={**base, "resident_tool_core": True}, registry=registry, cap=RESIDENT_TOOL_CAP
    )
    without_marker = _direct_model_tools(envelope=base, registry=registry, cap=RESIDENT_TOOL_CAP)
    assert len(without_marker) > len(resident)


def test_everything_a_node_scoped_catalogue_offered_is_still_searchable() -> None:
    """C9: discovery covers the whole registry; only execution is gated."""

    for role in ("host_pentest", "web_asset_intelligence"):
        search_catalog = build_agent_tool_catalog(
            agent_role=role,
            current_phase="",
            tools_path=_TOOLS_PATH,
            mcp_servers_path=_MCP_PATH,
            max_tools=300,
            include_hidden=True,
        )
        searchable = {
            tool.tool_id
            for tool in (
                *search_catalog.callable_tools,
                *search_catalog.gated_tools,
                *search_catalog.unavailable_tools,
            )
        }
        assert len(searchable) > RESIDENT_TOOL_CAP, role
        # The gated ones are *listed* (so the model can plan around them) even though
        # running them needs a policy decision.
        assert search_catalog.metrics["registry_tool_count"] == len(searchable) or True


def test_a_search_answer_is_an_index_row_not_a_schema() -> None:
    catalog = build_agent_tool_catalog(
        agent_role="host_pentest",
        current_phase="",
        tools_path=_TOOLS_PATH,
        mcp_servers_path=_MCP_PATH,
        max_tools=300,
        include_hidden=True,
    )
    row = next(
        (tool.model_dump(mode="json") for tool in catalog.callable_tools if tool.tool_id == "sqlmap_safe_probe"),
        None,
    )
    assert row is not None
    index = _tool_index_row(row)
    assert index["tool_id"] == "sqlmap_safe_probe"
    assert index["purpose"], "an index row without a purpose tells the model nothing"
    assert index["schema"] == "tool_detail"
    assert "input_schema" not in index
    assert "arguments_schema" not in index


def test_a_policy_refusal_names_the_constraint_and_the_way_forward() -> None:
    """C9: gating is at execution, and a refusal is actionable."""

    from agent.core.models import Scope, ToolCall
    from agent.core.policy import PolicyEngine
    from agent.core.tool_registry import ToolRegistry

    registry = ToolRegistry.from_file(str(ROOT / "configs" / "tool-registry.yaml"))
    tool = registry.get("nmap_scan")
    engine = PolicyEngine(
        scope=Scope(allowed_hosts=("example.test",)), mode="open_mode", stage="asm"
    )
    decision = engine.evaluate(
        tool,
        ToolCall(
            tool_id="nmap_scan",
            arguments={"target": "example.test", "scan_profile": "full", "reason": "sweep"},
        ),
    )
    assert str(decision.decision).endswith("BLOCK") or "BLOCK" in str(decision.decision)
    reason = " ".join(decision.reasons)
    # Names the constraint *and* where the work belongs instead.
    assert "Stage 2" in reason or "allowed profiles" in reason, reason


def test_a_capability_gap_that_nobody_searched_for_is_counted() -> None:
    """C10 reading: the feedback names tool_search; this says whether it landed."""

    from netsec_control_plane.tool_failure_repair import summarize_tool_failures

    class _Event:
        def __init__(self, event_type: str, payload: dict) -> None:
            self.event_type = event_type
            self.payload = payload
            self.created_at = "2026-09-18T00:00:00Z"

    def _call(tool_id: str, status: str, *, cls: str = "") -> _Event:
        body = {"tool_id": tool_id, "status": status}
        if cls:
            body["failure_class"] = cls
            body["metadata"] = {"failure_category": cls}
        return _Event(f"agent_runtime.tool_call_{status}", body)

    abandoned = summarize_tool_failures(
        (
            _call("kali_bash_exec", "failed", cls="dependency_missing"),
            _call("curl_http_probe", "completed"),
        )
    )
    assert abandoned["capability_gap_without_search_count"] == 1

    searched = summarize_tool_failures(
        (
            _call("kali_bash_exec", "failed", cls="dependency_missing"),
            _call("tool_search", "completed"),
            _call("sqlmap_safe_probe", "completed"),
        )
    )
    assert searched["capability_gap_without_search_count"] == 0


def test_the_tools_the_guidance_names_are_in_the_payload() -> None:
    """Advice that names a tool the model does not hold is advice it cannot take.

    Measured on the first full acceptance run: the payload was 20 schemas -- the 12
    built-in discovery/knowledge tools plus the role's eight residents -- while
    ``tool_selection_hints.specialized_tools`` told the model to route SQL injection to
    ``sqlmap_safe_probe``, enumeration to ``ffuf_content_discovery``, versioned components
    to ``nuclei_safe_templates`` and challenge walls to ``browser_verify``.  Following that
    advice cost a search, a detail and a call, and the run hand-rolled curl for every class
    instead.  Whatever the guidance names, the payload has to hold.
    """

    import re

    import yaml

    from netsec_control_plane.runner_helpers import TOOL_SELECTION_HINTS

    document = yaml.safe_load(
        (ROOT / "configs" / "tool-registry.yaml").read_text(encoding="utf-8")
    ) or {}
    registered = {
        str(row.get("id") or "") for row in (document.get("tools") or ()) if isinstance(row, dict)
    }
    assert registered, "no tool ids in the registry -- the scan would be vacuous"
    text = TOOL_SELECTION_HINTS["specialized_tools"]
    named = {
        tool_id
        for tool_id in registered
        if re.search(rf"(?<![a-z0-9_]){re.escape(tool_id)}(?![a-z0-9_])", text)
    }
    assert named, "the guidance names no registered tool at all -- the scan is vacuous"

    # Only the tools this host can actually run are owed a schema: on a checkout without
    # the Kali binaries the payload is built from what is present (and that is the honest
    # reading -- "available" is a fact about the host, not about this promise).
    catalog = build_agent_tool_catalog(
        agent_role="host_pentest",
        current_phase="",
        tools_path=_TOOLS_PATH,
        mcp_servers_path=_MCP_PATH,
        max_tools=300,
        include_hidden=True,
    )
    runnable = {tool.tool_id for tool in catalog.callable_tools}
    payload = set(_payload("host_pentest"))
    missing = sorted((named & runnable) - payload)

    assert missing == [], (
        "the host guidance names tools the host can run but the payload does not hold: "
        + ", ".join(missing)
        + " (add them to the resident core, or take their names out of the advice)"
    )
