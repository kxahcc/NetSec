from __future__ import annotations

import sys
import shutil
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))


def test_external_mcp_servers_and_schemas_share_one_yaml_parse(
    tmp_path: Path,
    monkeypatch,
) -> None:
    import yaml
    from netsec_control_plane import tool_capabilities

    path = tmp_path / "runtime.yaml"
    path.write_text(
        "\n".join(
            (
                "connectors:",
                "  mcp:",
                "    servers:",
                "      - id: server",
                "        enabled: true",
                "        transport: http",
                "        url: http://127.0.0.1:19999",
                "        approval_status: approved",
                "    tools:",
                "      - server_id: server",
                "        name: lookup",
                "        input_schema:",
                "          type: object",
            )
        ),
        encoding="utf-8",
    )
    calls = 0
    original_safe_load = yaml.safe_load

    def counting_safe_load(*args, **kwargs):
        nonlocal calls
        calls += 1
        return original_safe_load(*args, **kwargs)

    monkeypatch.setattr(tool_capabilities.yaml, "safe_load", counting_safe_load)
    warnings: list[str] = []

    servers = tool_capabilities._load_external_mcp_servers(str(path), warnings)
    tools = tool_capabilities._load_external_mcp_tool_schemas(str(path), warnings)
    repeated_servers = tool_capabilities._load_external_mcp_servers(str(path), warnings)
    repeated_tools = tool_capabilities._load_external_mcp_tool_schemas(str(path), warnings)

    assert len(servers) == len(repeated_servers) == 1
    assert len(tools) == len(repeated_tools) == 1
    assert calls == 1
    assert warnings == []


def test_registry_source_is_cached_by_file_signature(tmp_path: Path, monkeypatch) -> None:
    from netsec_control_plane import tool_capabilities
    from agent.core.tool_registry import ToolRegistry

    path = tmp_path / "tools.yaml"
    shutil.copyfile(ROOT / "configs" / "shared" / "tool-registry.yaml", path)
    calls = 0
    original_from_file = ToolRegistry.from_file

    def counting_from_file(*args, **kwargs):
        nonlocal calls
        calls += 1
        return original_from_file(*args, **kwargs)

    monkeypatch.setattr(tool_capabilities.ToolRegistry, "from_file", counting_from_file)
    warnings: list[str] = []

    first = tool_capabilities._load_registry(str(path), warnings)
    second = tool_capabilities._load_registry(str(path), warnings)

    assert first is second
    assert calls == 1
    assert warnings == []
