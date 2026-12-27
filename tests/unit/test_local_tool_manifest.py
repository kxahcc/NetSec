from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from netsec_control_plane.runtime_v3_tool_inventory import (  # noqa: E402
    build_platform_tool_inventory,
)
from netsec_execution_service import load_local_tool_installations  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityDependencyStatus,
    CapabilityProviderKind,
)


def _manifest(tmp_path: Path) -> Path:
    path = tmp_path / "installations.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": "netsec.local_tool_installations/1",
                "installations": [
                    {
                        "tool": "nmap",
                        "version": "7.95",
                        "installation_origin": "apt",
                        "upstream": "Nmap",
                        "entrypoint": "/usr/bin/nmap",
                        "resolved_path": "/usr/bin/nmap",
                        "managed_root": "",
                        "managed": False,
                        "kind": "binary",
                        "environment_profiles": ["kali-full"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_local_tool_manifest_loader_is_fail_soft_and_indexes_by_tool(
    tmp_path: Path,
) -> None:
    missing = load_local_tool_installations(tmp_path / "missing.json")
    assert missing["loaded"] is False
    assert missing["by_tool"] == {}

    loaded = load_local_tool_installations(_manifest(tmp_path))
    assert loaded["loaded"] is True
    assert loaded["by_tool"]["nmap"]["version"] == "7.95"
    assert loaded["by_tool"]["nmap"]["installation_origin"] == "apt"
    assert loaded["by_tool"]["nmap"]["environment_profiles"] == ("kali-full",)

    invalid = tmp_path / "invalid.json"
    invalid.write_text('{"schema_version":"wrong","installations":[]}', encoding="utf-8")
    rejected = load_local_tool_installations(invalid)
    assert rejected["loaded"] is False
    assert rejected["warnings"]


def test_tool_inventory_attaches_installation_origin_version_and_path(
    tmp_path: Path,
) -> None:
    catalog = SimpleNamespace(
        capability_packs=(
            SimpleNamespace(
                pack_id="fixture-tools",
                capabilities=(
                    SimpleNamespace(
                        capability_id="fixture.nmap",
                        domains=("recon",),
                        description="Run the reviewed nmap adapter.",
                        risk="medium",
                        metadata={"binary": "nmap"},
                        provider_chain=(CapabilityProviderKind.NATIVE_PROCESS,),
                    ),
                ),
            ),
        ),
        builtin_capabilities=(),
    )
    preflight = (
        SimpleNamespace(
            capability_id="fixture.nmap",
            status="available",
            reason="",
            selected_provider=CapabilityProviderKind.NATIVE_PROCESS,
            binary="nmap",
            dependencies=(
                CapabilityDependencyStatus(
                    provider=CapabilityProviderKind.NATIVE_PROCESS,
                    kind="binary",
                    name="nmap",
                    status="available",
                    detail="required binary is installed",
                ),
            ),
        ),
    )

    inventory = build_platform_tool_inventory(
        catalog_provider=lambda: catalog,
        capability_preflight_provider=lambda: preflight,
        installation_manifest_path=str(_manifest(tmp_path)),
    )

    item = inventory["items"][0]
    assert item["installation_origin"] == "apt"
    assert item["installation_version"] == "7.95"
    assert item["installation_path"] == "/usr/bin/nmap"
    assert item["dependencies"][0]["installation_origin"] == "apt"
    assert item["dependencies"][0]["installation_version"] == "7.95"
    assert inventory["installation_manifest"]["loaded"] is True
    assert inventory["installations"][0]["tool"] == "nmap"
    assert inventory["metrics"]["installation_total"] == 1
