from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.mcp_config import MCPConnectorDocument  # noqa: E402
from netsec_control_plane.mcp_probe import DefaultMCPConnectorProber, MCPConnectorProbeRequest  # noqa: E402


def test_mcp_stdio_probe_discovers_tools_without_calling_them(tmp_path: Path) -> None:
    calls_path = tmp_path / "calls.txt"
    server_path = tmp_path / "fake_mcp_stdio_server.py"
    server_path.write_text(
        """
import json
import sys
from pathlib import Path

calls = Path(sys.argv[1])

for line in sys.stdin:
    payload = json.loads(line)
    method = payload.get("method", "")
    calls.write_text(calls.read_text(encoding="utf-8") + method + "\\n" if calls.exists() else method + "\\n", encoding="utf-8")
    if payload.get("id") and method == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": payload["id"],
            "result": {
                "protocolVersion": payload["params"]["protocolVersion"],
                "serverInfo": {"name": "fake-stdio-mcp", "version": "unit"},
                "capabilities": {"tools": {}}
            }
        }), flush=True)
    elif payload.get("id") and method == "tools/list":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": payload["id"],
            "result": {
                "tools": [
                    {
                        "name": "ticket.search",
                        "title": "Search tickets",
                        "description": "Read-only ticket search.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"query": {"type": "string"}},
                            "required": ["query"]
                        }
                    }
                ]
            }
        }), flush=True)
""",
        encoding="utf-8",
    )

    connector = MCPConnectorDocument(
        server_id="fake-stdio",
        transport="stdio",
        command=(sys.executable, str(server_path), str(calls_path)),
        allowed_agent_roles=("supervisor",),
        phases=("report",),
    )
    response = DefaultMCPConnectorProber().probe(
        connector,
        MCPConnectorProbeRequest(timeout_seconds=3, discover_tools=True),
    )

    assert response.status == "ok"
    assert response.initialized is True
    assert response.server_info["name"] == "fake-stdio-mcp"
    assert [tool.tool_name for tool in response.discovered_tools] == ["ticket.search"]
    assert response.discovered_tools[0].import_status == "new"
    assert calls_path.read_text(encoding="utf-8").splitlines() == [
        "initialize",
        "notifications/initialized",
        "tools/list",
    ]
