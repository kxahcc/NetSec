from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

import netsec_control_plane.mcp_probe as mcp_probe  # noqa: E402
from netsec_control_plane.mcp_config import (  # noqa: E402
    LocalMCPConnectorConfigStore,
    MCPConnectorDocument,
    MCPConnectorUpdate,
    MCPToolSchemaImportRequest,
)
from netsec_control_plane.mcp_probe import DefaultMCPConnectorProber, MCPConnectorProbeRequest  # noqa: E402
from netsec_control_plane.mcp_secrets import mirror_secret  # noqa: E402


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


def test_mcp_stdio_process_termination_stops_descendant_tree(
    tmp_path: Path,
) -> None:
    heartbeat = tmp_path / "heartbeat.txt"
    child_script = tmp_path / "child.py"
    parent_script = tmp_path / "parent.py"
    child_script.write_text(
        """
import sys
import time
from pathlib import Path

heartbeat = Path(sys.argv[1])
while True:
    heartbeat.write_text(str(time.time()), encoding="utf-8")
    time.sleep(0.05)
""",
        encoding="utf-8",
    )
    parent_script.write_text(
        """
import subprocess
import sys
import time

subprocess.Popen([sys.executable, sys.argv[1], sys.argv[2]])
print("ready", flush=True)
time.sleep(30)
""",
        encoding="utf-8",
    )

    process = mcp_probe._start_stdio_process(
        [sys.executable, "-u", str(parent_script), str(child_script), str(heartbeat)],
        env=dict(os.environ),
    )
    try:
        assert process.stdout is not None
        assert process.stdout.readline().strip() == "ready"
        deadline = time.monotonic() + 3
        while not heartbeat.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert heartbeat.exists()
        mcp_probe._terminate_process(process)
        time.sleep(0.2)
        first = heartbeat.read_text(encoding="utf-8")
        time.sleep(0.4)
        second = heartbeat.read_text(encoding="utf-8")
    finally:
        mcp_probe._terminate_process(process)

    assert first == second


def test_mcp_stdio_probe_injects_only_declared_credentials(
    tmp_path: Path,
    monkeypatch,
) -> None:
    secret_file = tmp_path / "mcp-connectors.env"
    assert mirror_secret(
        "ACME_API_KEY",
        "acme-example",
        path=secret_file,
        allowed_names=("ACME_API_KEY",),
    ) is True
    monkeypatch.setenv("NETSEC_MCP_SECRET_FILE", str(secret_file))
    monkeypatch.setenv("DEEPSEEK_API_KEY", "model-provider-secret")
    server_path = tmp_path / "env_probe_server.py"
    server_path.write_text(
        """
import json
import os
import sys

for line in sys.stdin:
    payload = json.loads(line)
    if payload.get("id") and payload.get("method") == "initialize":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": payload["id"],
            "result": {
                "protocolVersion": payload["params"]["protocolVersion"],
                "serverInfo": {
                    "name": "env-probe",
                    "has_acme": os.environ.get("ACME_API_KEY") == "acme-example",
                    "has_model_key": "DEEPSEEK_API_KEY" in os.environ,
                },
                "capabilities": {"tools": {}},
            },
        }), flush=True)
    elif payload.get("id") and payload.get("method") == "tools/list":
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": payload["id"],
            "result": {"tools": []},
        }), flush=True)
""",
        encoding="utf-8",
    )
    connector = MCPConnectorDocument(
        server_id="custom-mcp",
        transport="stdio",
        command=(sys.executable, str(server_path)),
        credential_env=("ACME_API_KEY",),
    )

    response = DefaultMCPConnectorProber().probe(
        connector,
        MCPConnectorProbeRequest(timeout_seconds=3),
    )

    assert response.status == "ok"
    assert response.server_info["has_acme"] is True
    assert response.server_info["has_model_key"] is False


def test_mcp_stdio_probe_follows_tool_pagination_and_persists_annotations(
    tmp_path: Path,
) -> None:
    calls_path = tmp_path / "calls.txt"
    server_path = tmp_path / "paginated_mcp_stdio_server.py"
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
                "serverInfo": {"name": "paginated-stdio-mcp", "version": "unit"},
                "capabilities": {"tools": {}}
            }
        }), flush=True)
    elif payload.get("id") and method == "tools/list":
        cursor = (payload.get("params") or {}).get("cursor")
        if not cursor:
            result = {
                "tools": [{
                    "name": "ticket.page1",
                    "description": "Read-only first page.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"query": {"type": "string"}},
                        "required": ["query"]
                    },
                    "annotations": {
                        "readOnlyHint": True,
                        "openWorldHint": True,
                        "destructiveHint": False
                    }
                }],
                "nextCursor": "page-2"
            }
        else:
            result = {
                "tools": [{
                    "name": "ticket.page2",
                    "description": "Read-only second page.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"query": {"type": "string"}},
                        "required": ["query"]
                    },
                    "annotations": {"readOnlyHint": "true", "unknownHint": True}
                }]
            }
        print(json.dumps({
            "jsonrpc": "2.0",
            "id": payload["id"],
            "result": result
        }), flush=True)
""",
        encoding="utf-8",
    )

    connector = MCPConnectorDocument(
        server_id="paginated-stdio",
        transport="stdio",
        command=(sys.executable, str(server_path), str(calls_path)),
    )
    response = DefaultMCPConnectorProber().probe(
        connector,
        MCPConnectorProbeRequest(timeout_seconds=3, discover_tools=True),
    )

    assert response.status == "ok"
    assert [tool.tool_name for tool in response.discovered_tools] == [
        "ticket.page1",
        "ticket.page2",
    ]
    assert response.discovered_tools[0].annotations == {
        "readOnlyHint": True,
        "openWorldHint": True,
        "destructiveHint": False,
    }
    assert response.discovered_tools[1].annotations == {}
    assert calls_path.read_text(encoding="utf-8").splitlines() == [
        "initialize",
        "notifications/initialized",
        "tools/list",
        "tools/list",
    ]

    config_path = tmp_path / "runtime" / "mcp-connectors.yaml"
    store = LocalMCPConnectorConfigStore(
        config_path=config_path,
        defaults_path=tmp_path / "missing-defaults.yaml",
    )
    store.upsert(
        "paginated-stdio",
        MCPConnectorUpdate(enabled=False, transport="stdio", command=connector.command),
    )
    store.replace_tool_catalog(
        "paginated-stdio",
        tuple(
            (
                tool.tool_name,
                MCPToolSchemaImportRequest(
                    title=tool.tool_name,
                    description=tool.description,
                    input_schema=tool.input_schema,
                    annotations=tool.annotations,
                ),
            )
            for tool in response.discovered_tools
        ),
    )

    reloaded = LocalMCPConnectorConfigStore(
        config_path=config_path,
        defaults_path=tmp_path / "missing-defaults.yaml",
    ).response()
    annotations = {tool.tool_name: tool.annotations for tool in reloaded.tool_schemas}
    assert annotations["ticket.page1"]["readOnlyHint"] is True
    assert annotations["ticket.page2"] == {}


def test_mcp_http_probe_follows_tool_pagination(monkeypatch) -> None:
    calls: list[tuple[str, dict[str, object]]] = []

    def fake_exchange(url, payload, *, timeout_seconds, protocol_version, session_id="", allow_empty=False):
        del url, timeout_seconds
        method = str(payload.get("method") or "")
        params = dict(payload.get("params") or {})
        calls.append((method, params))
        if method == "initialize":
            return SimpleNamespace(
                result={"protocolVersion": protocol_version, "serverInfo": {"name": "paginated-http"}},
                session_id="session-1",
            )
        if method == "tools/list":
            cursor = params.get("cursor")
            if not cursor:
                return SimpleNamespace(
                    result={
                        "tools": [{
                            "name": "page.one",
                            "description": "First page.",
                            "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}},
                            "annotations": {"readOnlyHint": True},
                        }],
                        "nextCursor": "http-page-2",
                    },
                    session_id="session-1",
                )
            return SimpleNamespace(
                result={
                    "tools": [{
                        "name": "page.two",
                        "description": "Second page.",
                        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
                    }]
                },
                session_id="session-1",
            )
        return SimpleNamespace(result={} if allow_empty else {"sessionId": session_id}, session_id=session_id)

    monkeypatch.setattr(mcp_probe, "_post_jsonrpc_exchange", fake_exchange)
    response = DefaultMCPConnectorProber().probe(
        MCPConnectorDocument(
            server_id="paginated-http",
            transport="http",
            url="https://mcp.example.test/mcp",
        ),
        MCPConnectorProbeRequest(timeout_seconds=3, discover_tools=True),
    )

    assert response.status == "ok"
    assert [tool.tool_name for tool in response.discovered_tools] == ["page.one", "page.two"]
    tool_pages = [params for method, params in calls if method == "tools/list"]
    assert tool_pages == [{}, {"cursor": "http-page-2"}]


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


def test_mcp_tool_status_applies_tool_level_credential_verdicts(
    tmp_path: Path,
    monkeypatch,
) -> None:
    secret_file = tmp_path / "missing-mcp.env"
    monkeypatch.setenv("NETSEC_MCP_SECRET_FILE", str(secret_file))
    store = LocalMCPConnectorConfigStore(
        config_path=tmp_path / "runtime" / "mcp-connectors.yaml",
        defaults_path=tmp_path / "missing-defaults.yaml",
    )
    for server_id in ("osint", "cve"):
        store.upsert(
            server_id,
            MCPConnectorUpdate(
                enabled=True,
                transport="http",
                url=f"http://127.0.0.1:9900/{server_id}",
                approval_status="approved",
            ),
        )
    store.replace_tool_catalog(
        "osint",
        (
            (
                "dns_lookup",
                MCPToolSchemaImportRequest(
                    title="DNS lookup",
                    description="Public DNS records.",
                ),
            ),
            (
                "shodan_host",
                MCPToolSchemaImportRequest(
                    title="Shodan host",
                    description="Shodan host lookup.",
                ),
            ),
            (
                "need_key",
                MCPToolSchemaImportRequest(
                    title="Needs a key",
                    description="This tool requires an API key to run.",
                ),
            ),
        ),
    )
    store.replace_tool_catalog(
        "cve",
        (
            (
                "nvd_search",
                MCPToolSchemaImportRequest(
                    title="NVD search",
                    description="NVD CVE lookup; optional NVD key improves rate limits.",
                ),
            ),
        ),
    )

    response = store.response()
    tools = {(tool.server_id, tool.tool_name): tool for tool in response.tool_schemas}

    public = tools[("osint", "dns_lookup")]
    assert public.availability == "available_with_server"
    assert public.callable is True
    assert public.credential_mode == "ready"
    assert public.credential_source == "public"

    blocked = tools[("osint", "shodan_host")]
    assert blocked.availability == "blocked_by_credentials"
    assert blocked.callable is False
    assert blocked.credential_mode == "blocked"
    assert blocked.missing_credentials == ("SHODAN_API_KEY",)

    unverified = tools[("osint", "need_key")]
    assert unverified.availability == "blocked_by_credentials"
    assert unverified.callable is False
    assert unverified.credential_mode == "unverified"

    degraded = tools[("cve", "nvd_search")]
    assert degraded.availability == "available_with_server"
    assert degraded.callable is True
    assert degraded.credential_mode == "degraded"
    assert degraded.missing_credentials == ("NVD_API_KEY",)

    assert response.metrics["available_tool_count"] == 2
    assert response.metrics["tool_blocked_by_credentials_count"] == 2
    assert response.metrics["tool_degraded_count"] == 1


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
