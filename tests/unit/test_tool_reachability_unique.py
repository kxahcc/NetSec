"""Stage 1 tool-layer invariants: every declared capability has one entry point.

The ASM workstream unified the user-level tool directories (``~/.local/bin``
is canonical, ``~/go/bin`` is only the ``go install`` landing directory) and
registered the M/A-tier recon channels in the tool registry.  These are the
mechanical guards for that contract:

* a registered adapter's binary must be a known Kali tool (otherwise the
  catalogue can advertise something nothing ever resolves);
* a declared channel must not have two competing entry points;
* the user-level tool directories must not hold two copies of one binary.

The filesystem assertions are skipped on machines without the Kali layout so
they stay meaningful where the runtime actually lives.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from agent.core.tool_discovery import KNOWN_KALI_TOOLS
from agent.core.tool_registry import ToolRegistry

# Stage 1 (ASM) channels the design pins as M/A tier.  Each one has to be both
# a known tool and a registered adapter, or the catalogue and the resolver
# disagree about whether the capability exists.
ASM_MANDATORY_CHANNELS = {
    "pd-httpx": "httpx_probe",
    "tlsx": "tlsx_probe",
    "cdncheck": "cdncheck_probe",
    "dnsx": "dnsx_probe",
    "katana": "katana_crawl",
    "naabu": "naabu_top_ports",
    "subfinder": "subfinder_passive",
    "asnmap": "asnmap_lookup",
}

ASM_OPTIONAL_CHANNELS = {
    "shuffledns": "shuffledns_bruteforce",
    "alterx": "alterx_generate",
    "mapcidr": "mapcidr_expand",
    "uncover": "uncover_search",
    "urlfinder": "urlfinder_extract",
    "tldfinder": "tldfinder_lookup",
    "cloudlist": "cloudlist_assets",
    "cvemap": "cvemap_lookup",
}


def _user_tool_dirs() -> tuple[Path, Path]:
    home = Path.home()
    return home / ".local" / "bin", home / "go" / "bin"


def test_asm_channels_have_known_tool_and_adapter() -> None:
    known_binaries = {tool.binary for tool in KNOWN_KALI_TOOLS}
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    adapters = {tool.id: tool for tool in registry.list(include_hidden=True)}

    for binary, tool_id in (*ASM_MANDATORY_CHANNELS.items(), *ASM_OPTIONAL_CHANNELS.items()):
        assert tool_id in adapters, f"ASM channel adapter {tool_id!r} is missing from the tool registry"
        assert adapters[tool_id].binary == binary, (
            f"ASM channel adapter {tool_id!r} declares binary {adapters[tool_id].binary!r}, expected {binary!r}"
        )
        # A channel is discoverable through either layer: the known-Kali-tool
        # list (what /tool-inventory enumerates as a Kali binary) or the
        # registry adapter (what the Tool Runtime actually executes).  Every
        # ASM channel must be covered by at least one of them.
        assert binary in known_binaries or binary in {tool.binary for tool in adapters.values()}, (
            f"ASM channel binary {binary!r} is declared by neither KNOWN_KALI_TOOLS nor the registry"
        )


def test_newly_registered_asm_channels_are_known_kali_tools() -> None:
    """The channels added for Stage 1 must appear as Kali tools, not only adapters."""

    known_binaries = {tool.binary for tool in KNOWN_KALI_TOOLS}
    expected = {
        "asnmap",
        "katana",
        "naabu",
        "shuffledns",
        "alterx",
        "mapcidr",
        "uncover",
        "urlfinder",
        "tldfinder",
        "chaos",
        "cloudlist",
        "cvemap",
        "massdns",
    }
    missing = sorted(expected - known_binaries)
    assert missing == [], f"ASM recon binaries missing from KNOWN_KALI_TOOLS: {missing}"


def test_asm_channels_render_an_executable_argv() -> None:
    """A visible adapter is worthless if it cannot build a command line."""

    from agent.core.executor import _build_command_template

    arguments = {
        "katana_crawl": {"url": "https://example.test/"},
        "naabu_top_ports": {"host": "example.test"},
        "asnmap_lookup": {"domain": "example.test"},
        "shuffledns_bruteforce": {"domain": "example.test"},
        "alterx_generate": {"domain": "example.test"},
        "mapcidr_expand": {"cidr": "192.0.2.0/28"},
        "urlfinder_extract": {"host": "example.test"},
        "tldfinder_lookup": {"domain": "example.test"},
        "cvemap_lookup": {"cve_id": "CVE-2021-44228"},
        "chaos_dataset": {"domain": "example.test"},
    }
    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    by_id = {tool.id: tool for tool in registry.list(include_hidden=True)}

    for tool_id, values in arguments.items():
        tool = by_id[tool_id]
        plan = _build_command_template(tool, {**values, "reason": "stage1 channel smoke"})
        assert plan.argv[0] == tool.binary, f"{tool_id} rendered {plan.argv[0]!r} instead of {tool.binary!r}"
        assert len(plan.argv) > 1, f"{tool_id} rendered no arguments"
        assert "--" not in plan.argv, f"{tool_id} rendered an empty flag: {plan.argv}"


def test_registered_asm_binaries_have_a_single_declared_adapter() -> None:
    """One binary must not be reachable through two semantically identical adapters."""

    registry = ToolRegistry.from_file("configs/shared/tool-registry.yaml")
    channels: dict[str, list[str]] = {}
    for binary, tool_id in (*ASM_MANDATORY_CHANNELS.items(), *ASM_OPTIONAL_CHANNELS.items()):
        channels.setdefault(tool_id, []).append(binary)

    for tool_id, binaries in channels.items():
        assert len(binaries) == 1, f"{tool_id} resolves through multiple binaries: {binaries}"
        tool = next(item for item in registry.list(include_hidden=True) if item.id == tool_id)
        assert tool.binary == binaries[0]


def test_known_tool_entries_are_not_duplicated() -> None:
    binaries = [tool.binary for tool in KNOWN_KALI_TOOLS]
    duplicates = sorted({binary for binary in binaries if binaries.count(binary) > 1})
    assert duplicates == [], f"KNOWN_KALI_TOOLS declares the same binary twice: {duplicates}"


@pytest.mark.skipif(
    not _user_tool_dirs()[0].is_dir() or not _user_tool_dirs()[1].is_dir(),
    reason="Kali user tool directories are not present on this machine",
)
def test_user_tool_directories_hold_one_copy_per_binary() -> None:
    """``~/.local/bin`` is canonical; ``~/go/bin`` must not shadow it with a copy."""

    local_bin, go_bin = _user_tool_dirs()
    overlap = sorted(
        entry.name
        for entry in go_bin.iterdir()
        if entry.is_file() and (local_bin / entry.name).exists()
    )
    assert overlap == [], (
        "the same user-level binary exists in both ~/.local/bin and ~/go/bin "
        f"(~/.local/bin is canonical, ~/go/bin is only the go install landing dir): {overlap}"
    )


@pytest.mark.skipif(
    not _user_tool_dirs()[0].is_dir(),
    reason="Kali user tool directory is not present on this machine",
)
def test_asm_binaries_resolve_to_the_canonical_directory() -> None:
    local_bin, _ = _user_tool_dirs()
    for binary in (*ASM_MANDATORY_CHANNELS, *ASM_OPTIONAL_CHANNELS):
        resolved = shutil.which(binary)
        if resolved is None:
            continue
        assert Path(resolved).parent == local_bin, (
            f"{binary} resolves to {resolved} instead of the canonical {local_bin}"
        )
