"""An approved MCP connector must never disappear from the agent catalog.

Measured defect (three approved connectors, 41 + 39 + 37 tools): the agent's
external MCP list was sliced with ``rows[:max_tools]`` in configuration order,
so with ``max_tools=64`` the agent saw all of ``cve``, part of
``github-security`` and none of ``osint``.  The server was enabled, approved and
probing fine - it was simply invisible to the model, which is a capability
deletion disguised as a size cap.
"""

from __future__ import annotations

from netsec_control_plane.tool_capabilities import (
    _fair_external_mcp_slice,
    _mcp_server_of_tool_id,
)


class _Tool:
    def __init__(self, tool_id: str) -> None:
        self.tool_id = tool_id


def _rows(sizes: dict[str, int]) -> tuple[_Tool, ...]:
    rows: list[_Tool] = []
    for server, count in sizes.items():
        rows.extend(_Tool(f"external_mcp:{server}:t{index}") for index in range(count))
    return tuple(rows)


def test_three_approved_connectors_all_reach_the_agent_catalog() -> None:
    rows = _rows({"cve": 41, "github-security": 39, "osint": 37})
    kept = _fair_external_mcp_slice(rows, max_tools=64)
    servers = {_mcp_server_of_tool_id(row.tool_id) for row in kept}
    assert servers == {"cve", "github-security", "osint"}
    assert len(kept) == 117, "a normal three-connector setup is exposed in full"


def test_a_reached_ceiling_still_shares_across_servers() -> None:
    rows = _rows({"a": 100, "b": 100, "c": 100})
    kept = _fair_external_mcp_slice(rows, max_tools=64)
    counts: dict[str, int] = {}
    for row in kept:
        counts[_mcp_server_of_tool_id(row.tool_id)] = counts.get(_mcp_server_of_tool_id(row.tool_id), 0) + 1
    assert set(counts) == {"a", "b", "c"}, "a truncated catalog must not delete a provider"
    assert max(counts.values()) - min(counts.values()) <= 1
    assert len(kept) == 135


def test_single_server_still_respects_the_size_budget() -> None:
    rows = _rows({"only": 300})
    assert len(_fair_external_mcp_slice(rows, max_tools=64)) == 64
    assert _fair_external_mcp_slice((), max_tools=64) == ()
    assert all(isinstance(row, _Tool) for row in rows[:1])


def test_reconnaissance_catalog_exposes_every_connector_tool(tmp_path) -> None:
    """The foundation the later white-box / supply-chain stages stand on.

    If keys are configured and the target is complex, the reconnaissance phase
    must actually be able to call osint / cve / github-security tools.  This
    builds a real catalog from a three-connector config and asserts the chain:
    every server present, every tool callable and visible, nothing gated.
    """

    import yaml

    from netsec_control_plane.tool_capabilities import build_agent_tool_catalog

    servers = []
    tools = []
    for server_id, count in (("cve", 41), ("github-security", 39), ("osint", 37)):
        servers.append(
            {
                "server_id": server_id,
                "enabled": True,
                "transport": "stdio",
                "command": ["bash", "run-mcp-connector.sh", server_id],
                "approval_status": "approved",
            }
        )
        tools.extend(
            {
                "server_id": server_id,
                "name": f"tool_{index}",
                "title": f"{server_id} tool {index}",
                "input_schema": {"type": "object", "properties": {}},
            }
            for index in range(count)
        )
    mcp_path = tmp_path / "mcp-connectors.yaml"
    mcp_path.write_text(
        yaml.safe_dump({"schema_version": "netsec.mcp_connectors/3", "servers": servers, "tools": tools}),
        encoding="utf-8",
    )
    tools_path = tmp_path / "tools.yaml"
    tools_path.write_text("tools: []\n", encoding="utf-8")

    catalog = build_agent_tool_catalog(
        agent_role="web_asset_intelligence",
        current_phase="web_surface_assessment",
        tools_path=str(tools_path),
        mcp_servers_path=str(mcp_path),
        max_tools=300,
    )

    by_server: dict[str, int] = {}
    for tool in catalog.external_mcp_tools:
        by_server[_mcp_server_of_tool_id(tool.tool_id)] = by_server.get(_mcp_server_of_tool_id(tool.tool_id), 0) + 1
    assert by_server == {"cve": 41, "github-security": 39, "osint": 37}
    assert all(tool.callable for tool in catalog.external_mcp_tools)
    assert all(tool.visible_to_llm for tool in catalog.external_mcp_tools)
    assert not [tool for tool in catalog.gated_tools if tool.tool_id.startswith("external_mcp:")]
