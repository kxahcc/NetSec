from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.mcp_config import (  # noqa: E402
    LocalMCPConnectorConfigStore,
    MCPConnectorDocument,
    MCPConnectorUpdate,
    MCPToolSchemaImportRequest,
)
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


def test_runtime_defaults_register_server_approval_gated_mcp_connectors(tmp_path: Path) -> None:
    defaults_path = Path(__file__).resolve().parents[2] / "configs" / "runtime-v3" / "control-plane.yaml"
    store = LocalMCPConnectorConfigStore(
        config_path=tmp_path / "missing-runtime-mcp.yaml",
        defaults_path=defaults_path,
    )

    response = store.response()
    connectors = {item.server_id: item for item in response.connectors}

    assert set(connectors) >= {"github-security", "cve", "osint"}
    assert connectors["github-security"].command == ("npx", "-y", "github-security-mcp@0.1.0")
    assert connectors["cve"].command == ("npx", "-y", "cve-mcp@0.2.0")
    assert connectors["osint"].command == ("npx", "-y", "osint-mcp-server@0.2.0")
    # Defaults are approval-gated: only the reviewed CVE enrichment connector
    # is enabled+approved; optional connectors stay pending and disabled.
    assert not connectors["github-security"].enabled
    assert connectors["github-security"].approval_status == "pending"
    assert connectors["cve"].enabled
    assert connectors["cve"].approval_status == "approved"
    assert not connectors["osint"].enabled
    assert connectors["osint"].approval_status == "pending"


def test_mcp_tools_list_refresh_atomically_removes_stale_catalog_entries(tmp_path: Path) -> None:
    store = LocalMCPConnectorConfigStore(
        config_path=tmp_path / "runtime" / "mcp-connectors.yaml",
        defaults_path=tmp_path / "missing-runtime-defaults.yaml",
    )
    store.upsert(
        "catalog-test",
        MCPConnectorUpdate(
            enabled=False,
            transport="http",
            url="http://127.0.0.1:9900/mcp",
            approval_status="pending",
        ),
    )
    first = store.replace_tool_catalog(
        "catalog-test",
        (
            ("ticket.search", MCPToolSchemaImportRequest(title="Search tickets")),
            ("ticket.get", MCPToolSchemaImportRequest(title="Get ticket")),
        ),
    )
    second = store.replace_tool_catalog(
        "catalog-test",
        (("ticket.search", MCPToolSchemaImportRequest(title="Search tickets")),),
    )

    assert {tool.tool_name for tool in first.tool_schemas} == {"ticket.search", "ticket.get"}
    assert [tool.tool_name for tool in second.tool_schemas] == ["ticket.search"]
    assert second.metrics["tool_schema_count"] == 1
    assert "ticket.get" not in store.config_path.read_text(encoding="utf-8")


def test_mcp_server_identity_change_revokes_server_approval(
    tmp_path: Path,
    monkeypatch,
) -> None:
    store = LocalMCPConnectorConfigStore(
        config_path=tmp_path / "runtime" / "mcp-connectors.yaml",
        defaults_path=tmp_path / "missing-runtime-defaults.yaml",
    )
    store.upsert(
        "identity-test",
        MCPConnectorUpdate(
            enabled=True,
            transport="http",
            url="http://127.0.0.1:9900/mcp",
            approval_status="approved",
        ),
    )
    store.replace_tool_catalog(
        "identity-test",
        (("ticket.search", MCPToolSchemaImportRequest(title="Search tickets")),),
    )

    changed = store.upsert(
        "identity-test",
        MCPConnectorUpdate(
            enabled=True,
            transport="http",
            url="http://127.0.0.1:9910/mcp",
            approval_status="approved",
        ),
    )

    assert changed.connector is not None
    assert changed.connector.approval_status == "pending"
    assert changed.connector.enabled is False
    assert changed.connector.availability == "disabled"
    assert changed.tool_schemas[0].availability == "blocked_by_server"


def test_mcp_store_write_invalidates_cache_even_with_identical_file_stat(
    tmp_path: Path,
    monkeypatch,
) -> None:
    store = LocalMCPConnectorConfigStore(
        config_path=tmp_path / "mcp-connectors.yaml",
        defaults_path=tmp_path / "missing-defaults.yaml",
    )
    original_stat = Path.stat
    fixed = SimpleNamespace(st_mtime_ns=1, st_size=1)

    def stable_stat(path: Path, *args, **kwargs):
        if path == store.config_path:
            return fixed
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", stable_stat)
    store.upsert(
        "cache-test",
        MCPConnectorUpdate(
            enabled=True,
            transport="http",
            url="http://127.0.0.1:9900/mcp",
            approval_status="approved",
        ),
    )
    first_read = store.get_document_with_source()
    assert first_read[0].connectors[0].approval_status == "approved"
    changed = store.upsert(
        "cache-test",
        MCPConnectorUpdate(
            enabled=True,
            transport="http",
            url="http://127.0.0.1:9910/mcp",
            approval_status="approved",
        ),
    )
    assert changed.connector is not None
    assert changed.connector.approval_status == "pending"
    assert store.get_document_with_source()[0].connectors[0].approval_status == "pending"
