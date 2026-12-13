from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3.external_domain_tools import (  # noqa: E402
    build_external_domain_handlers,
)
from netsec_runtime_v3_contracts import CapabilityProviderKind  # noqa: E402


class _Runner:
    def __init__(self, *, stdout: str = "ok", exit_code: int = 0) -> None:
        self.stdout = stdout
        self.exit_code = exit_code
        self.calls: list[list[str]] = []

    def run(self, argv, **_kwargs):
        self.calls.append(list(argv))
        return SimpleNamespace(exit_code=self.exit_code, stdout=self.stdout, stderr="")


def test_binary_analysis_capabilities_use_fixed_read_only_argv(tmp_path: Path) -> None:
    runner = _Runner(stdout="disassembly")
    handlers = build_external_domain_handlers(runner)
    binary = tmp_path / "sample.bin"
    binary.write_bytes(b"\x7fELF")
    provider = CapabilityProviderKind.NATIVE_PROCESS

    handlers["binary.disassemble"](
        {
            "path": str(binary),
            "start_address": "0x401000",
            "stop_address": "0x401100",
        },
        None,
        provider,
    )
    handlers["binary.symbols"]({"path": str(binary)}, None, provider)
    handlers["binary.security"]({"path": str(binary)}, None, provider)

    assert runner.calls[0] == [
        "objdump",
        "-d",
        "-M",
        "intel",
        str(binary.resolve()),
        "--start-address=0x401000",
        "--stop-address=0x401100",
    ]
    assert runner.calls[1] == ["readelf", "-Ws", str(binary.resolve())]
    assert runner.calls[2] == ["checksec", f"--file={binary.resolve()}"]


def test_forensics_metadata_and_pcap_handlers_are_structured(tmp_path: Path) -> None:
    metadata = [{"FileName": "evidence.bin", "FileType": "ELF"}]
    runner = _Runner(stdout=json.dumps(metadata))
    handlers = build_external_domain_handlers(runner)
    artifact = tmp_path / "evidence.bin"
    artifact.write_bytes(b"evidence")
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"pcap")
    provider = CapabilityProviderKind.NATIVE_PROCESS

    metadata_result = handlers["forensics.metadata"](
        {"path": str(artifact)},
        None,
        provider,
    )
    handlers["forensics.pcap.summary"]({"path": str(pcap)}, None, provider)

    assert metadata_result["payload"]["metadata"] == metadata
    assert runner.calls[0] == ["exiftool", "-j", "-s", str(artifact.resolve())]
    assert runner.calls[1] == [
        "tshark",
        "-r",
        str(pcap.resolve()),
        "-q",
        "-z",
        "io,phs",
    ]


def test_external_domain_handler_failure_stays_an_observation_error(
    tmp_path: Path,
) -> None:
    runner = _Runner(stdout="", exit_code=2)
    handlers = build_external_domain_handlers(runner)
    binary = tmp_path / "broken.bin"
    binary.write_bytes(b"broken")

    result = handlers["binary.symbols"](
        {"path": str(binary)},
        None,
        CapabilityProviderKind.NATIVE_PROCESS,
    )

    assert result["status"] == "error"
    assert result["payload"]["exit_code"] == 2
