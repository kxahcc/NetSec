from __future__ import annotations

import base64
import io
import sys
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import build_domain_pack_registry  # noqa: E402
from netsec_agent_framework.runtime_v3.domain_primitives import (  # noqa: E402
    archive_list,
    binary_inspect,
    crypto_number_theory,
    crypto_transform,
    ctf_flag_scan,
    forensics_inspect,
)
from netsec_runtime_v3_contracts import CapabilityProviderKind, TaskSpec  # noqa: E402


def _task() -> TaskSpec:
    return TaskSpec(
        task_id="task-primitives",
        objective="Inspect challenge artifacts.",
        task_type="ctf",
    )


def test_crypto_transform_covers_encoding_classical_and_hash_primitives() -> None:
    task = _task()
    provider = CapabilityProviderKind.PYTHON_RUNTIME

    base32 = crypto_transform(
        {"operation": "base32_encode", "data": "hello"},
        task,
        provider,
    )
    rot13 = crypto_transform(
        {"operation": "rot13", "data": "Uryyb"},
        task,
        provider,
    )
    digest = crypto_transform(
        {"operation": "sha512", "data": "hello"},
        task,
        provider,
    )

    assert base32["payload"]["body"] == b"NBSWY3DP"
    assert rot13["payload"]["body"] == b"Hello"
    assert len(digest["payload"]["body"]) == 128


def test_crypto_number_theory_supports_factor_and_modular_arithmetic() -> None:
    task = _task()
    provider = CapabilityProviderKind.PYTHON_RUNTIME

    factors = crypto_number_theory(
        {"operation": "factor", "values": [360]},
        task,
        provider,
    )
    inverse = crypto_number_theory(
        {"operation": "modinv", "values": [17, 3120]},
        task,
        provider,
    )
    modexp = crypto_number_theory(
        {"operation": "modexp", "values": [2790, 2753, 3233]},
        task,
        provider,
    )

    assert factors["payload"]["result"] == [2, 2, 2, 3, 3, 5]
    assert inverse["payload"]["result"] == 2753
    assert modexp["payload"]["result"] == 65


def test_binary_inspect_reports_elf_identity_entropy_hashes_and_strings() -> None:
    data = bytearray(128)
    data[:4] = b"\x7fELF"
    data[4] = 2
    data[5] = 1
    data[6] = 1
    data[16:18] = (2).to_bytes(2, "little")
    data[18:20] = (62).to_bytes(2, "little")
    data[24:32] = (0x401000).to_bytes(8, "little")
    data[64:76] = b"FLAG{ELFtest"

    result = binary_inspect(
        {"base64": base64.b64encode(bytes(data)).decode("ascii")},
        _task(),
        CapabilityProviderKind.PYTHON_RUNTIME,
    )

    assert result["payload"]["format"] == "elf"
    assert result["payload"]["elf"]["class"] == "64-bit"
    assert result["payload"]["elf"]["machine"] == "x86-64"
    assert result["payload"]["elf"]["entry"] == "0x401000"
    assert result["payload"]["entropy"] > 0
    assert len(result["payload"]["sha256"]) == 64
    assert any("FLAG" in item for item in result["payload"]["strings"])


def test_forensics_reports_embedded_signature_offsets() -> None:
    result = forensics_inspect(
        {"data": "header:%PDF-1.7"},
        _task(),
        CapabilityProviderKind.PYTHON_RUNTIME,
    )

    assert result["payload"]["embedded_signatures"] == [{"kind": "pdf", "offset": 7}]
    assert result["payload"]["size"] > 0


def test_archive_list_reads_zip_without_extracting() -> None:
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w") as archive:
        archive.writestr("challenge/readme.txt", "hello")

    result = archive_list(
        {"base64": base64.b64encode(payload.getvalue()).decode("ascii")},
        _task(),
        CapabilityProviderKind.PYTHON_RUNTIME,
    )

    assert result["payload"]["entries"][0]["name"] == "challenge/readme.txt"
    assert result["payload"]["entries"][0]["size"] == 5


def test_flag_scan_returns_candidates_without_claiming_acceptance() -> None:
    result = ctf_flag_scan(
        {"data": "noise flag{example_candidate} more noise CTF{second_candidate}"},
        _task(),
        CapabilityProviderKind.PYTHON_RUNTIME,
    )

    values = {item["value"] for item in result["payload"]["candidates"]}
    assert "flag{example_candidate}" in values
    assert "CTF{second_candidate}" in values
    assert "still required" in result["summary"]


def test_new_cross_domain_capabilities_are_discoverable(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    task = _task().model_copy(
        update={
            "capability_packs": (
                "crypto",
                "binary-re",
                "forensics",
                "ctf",
            )
        }
    )

    capability_ids = {
        item.capability_id for item in registry.capabilities_for_task(task)
    }

    assert {
        "crypto.transform",
        "crypto.number_theory",
        "binary.inspect",
        "binary.strings",
        "binary.disassemble",
        "binary.symbols",
        "binary.security",
        "forensics.inspect",
        "forensics.metadata",
        "forensics.pcap.summary",
        "ctf.archive.list",
        "ctf.flag.scan",
    } <= capability_ids
