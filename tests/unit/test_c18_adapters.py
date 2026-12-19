from __future__ import annotations

import sys
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agent.core.tool_registry import ToolRegistry  # noqa: E402
from agent.core.tool_discovery import _augmented_path_env  # noqa: E402
from netsec_control_plane.tool_capabilities import _availability  # noqa: E402


EXPECTED = {
    "tlsx_probe": ("tlsx", False),
    "cdncheck_probe": ("cdncheck", False),
    "arjun_parameter_discovery": ("arjun", False),
    "wfuzz_parameter_fuzz": ("wfuzz", False),
    "jwt_tool_analyze": ("jwt_tool", False),
    "ysoserial_generate": ("ysoserial", True),
    "phpggc_generate": ("phpggc", True),
    "impacket_secretsdump": ("impacket-secretsdump", True),
    "impacket_psexec": ("impacket-psexec", True),
    "impacket_mssqlclient": ("impacket-mssqlclient", True),
    "cewl_wordlist": ("cewl", False),
    "dnsrecon_enum": ("dnsrecon", False),
    "dnsx_probe": ("dnsx", False),
    "ssh_audit_scan": ("ssh-audit", False),
    "smbmap_share_enum": ("smbmap", False),
}


def test_c18_command_template_adapters_registered() -> None:
    registry = ToolRegistry.from_file(
        Path(__file__).resolve().parents[2] / "configs" / "shared" / "tool-registry.yaml"
    )
    for tool_id, (binary, gated) in EXPECTED.items():
        tool = registry.get(tool_id)
        assert tool is not None, tool_id
        assert tool.binary == binary, tool_id
        template = (tool.policy or {}).get("command_template") or []
        assert template and template[0] == binary, f"{tool_id} command_template must start with {binary}"
        assert tool.input_schema is not None, tool_id
        assert tool.requires_human_gate == gated, tool_id


def test_c18_adapter_schemas_carry_key_fields() -> None:
    registry = ToolRegistry.from_file(
        Path(__file__).resolve().parents[2] / "configs" / "shared" / "tool-registry.yaml"
    )
    assert "url" in (registry.get("arjun_parameter_discovery").input_schema or {})
    assert "token" in (registry.get("jwt_tool_analyze").input_schema or {})
    assert "payload" in (registry.get("ysoserial_generate").input_schema or {})
    assert "host" in (registry.get("smbmap_share_enum").input_schema or {})
    assert "domain" in (registry.get("dnsrecon_enum").input_schema or {})


def test_augmented_path_env_includes_user_bin_dirs() -> None:
    value = _augmented_path_env()
    normalized = value.replace("\\", "/")
    home = str(Path.home()).replace("\\", "/")
    assert f"{home}/.local/bin" in normalized
    assert f"{home}/go/bin" in normalized
    assert os.environ.get("PATH", "") in value


def test_reserved_control_plane_binary_reports_internal() -> None:
    for binary in ("internal", "netsec-control-plane", "netsec-web-traffic"):
        status, path = _availability(binary, {})
        assert status == "internal"
        assert path is None
