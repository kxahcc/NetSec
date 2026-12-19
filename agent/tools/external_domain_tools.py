from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Mapping

from netsec_runtime_v3_contracts import CapabilityProviderKind


ProcessRunner = Callable[..., Any]


def _path(
    arguments: Mapping[str, Any],
    *,
    workspace: Path | None = None,
) -> str:
    value = str(arguments.get("path") or "").strip()
    if not value:
        raise ValueError("path is required")
    if workspace is None:
        return str(Path(value).expanduser().resolve())
    root = workspace.resolve()
    candidate = Path(value)
    if str(value).replace("\\", "/").startswith("/workspace/"):
        candidate = Path(value.replace("\\", "/").split("/workspace/", 1)[1])
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        return str(candidate.resolve().relative_to(root))
    except (OSError, ValueError) as exc:
        raise ValueError("path is outside the task workspace") from exc


def _result(provider_name: str, result: Any, *, detail: dict[str, Any] | None = None):
    exit_code = int(getattr(result, "exit_code", 1))
    stdout = str(getattr(result, "stdout", ""))
    stderr = str(getattr(result, "stderr", ""))
    return {
        "kind": f"{provider_name}_result",
        "status": "ok" if exit_code == 0 else "error",
        "summary": f"{provider_name} exited {exit_code}",
        "payload": {
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            **(detail or {}),
        },
    }


def build_external_domain_handlers(
    runner: ProcessRunner,
    *,
    workspace: Path | None = None,
):
    cwd = str(workspace.resolve()) if workspace is not None else None

    def binary_disassemble(
        arguments: Mapping[str, Any],
        task: Any,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        argv = [
            "objdump",
            "-d",
            "-M",
            "intel",
            _path(arguments, workspace=workspace),
        ]
        start = str(arguments.get("start_address") or "").strip()
        stop = str(arguments.get("stop_address") or "").strip()
        if start or stop:
            argv.extend(
                [
                    f"--start-address={start or '0'}",
                    f"--stop-address={stop}" if stop else "--stop-address=0xffffffffffffffff",
                ]
            )
        result = runner.run(argv, cwd=cwd)
        return _result("binary_disassembly", result)

    def binary_symbols(
        arguments: Mapping[str, Any],
        task: Any,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        result = runner.run(
            ["readelf", "-Ws", _path(arguments, workspace=workspace)],
            cwd=cwd,
        )
        return _result("binary_symbols", result)

    def binary_security(
        arguments: Mapping[str, Any],
        task: Any,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        result = runner.run(
            ["checksec", f"--file={_path(arguments, workspace=workspace)}"],
            cwd=cwd,
        )
        return _result("binary_security", result)

    def forensics_metadata(
        arguments: Mapping[str, Any],
        task: Any,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        result = runner.run(
            ["exiftool", "-j", "-s", _path(arguments, workspace=workspace)],
            cwd=cwd,
        )
        metadata: Any = []
        if int(getattr(result, "exit_code", 1)) == 0:
            try:
                metadata = json.loads(str(getattr(result, "stdout", "") or "[]"))
            except json.JSONDecodeError:
                metadata = []
        return _result("forensics_metadata", result, detail={"metadata": metadata})

    def forensics_pcap_summary(
        arguments: Mapping[str, Any],
        task: Any,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        result = runner.run(
            [
                "tshark",
                "-r",
                _path(arguments, workspace=workspace),
                "-q",
                "-z",
                "io,phs",
            ],
            cwd=cwd,
        )
        return _result("forensics_pcap_summary", result)

    return {
        "binary.disassemble": binary_disassemble,
        "binary.symbols": binary_symbols,
        "binary.security": binary_security,
        "forensics.metadata": forensics_metadata,
        "forensics.pcap.summary": forensics_pcap_summary,
    }


__all__ = ["build_external_domain_handlers"]
