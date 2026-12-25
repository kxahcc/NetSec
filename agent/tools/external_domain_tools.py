from __future__ import annotations

import json
import re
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
        mode = str(arguments.get("mode") or "disassembly").strip().casefold()
        if mode == "decompile":
            return _r2_decompile(arguments)
        if mode != "disassembly":
            raise ValueError("binary.disassemble mode must be disassembly or decompile")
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

    def _r2_argv(commands: tuple[str, ...], target: str) -> list[str]:
        argv = [
            "r2",
            "-q",
            "-e",
            "scr.color=false",
            "-e",
            "bin.relocs.apply=true",
        ]
        for command in (*commands, "q"):
            argv.extend(("-c", command))
        argv.append(target)
        return argv

    def _r2_decompile(arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        target = _path(arguments, workspace=workspace)
        try:
            listing = runner.run(
                _r2_argv(("aaa", "aflj"), target),
                cwd=cwd,
            )
        except (OSError, ValueError) as exc:
            return {
                "kind": "binary_disassembly",
                "status": "error",
                "summary": f"r2 decompiler unavailable: {type(exc).__name__}: {exc}",
                "payload": {"mode": "decompile", "backend": "r2-pdc", "error": str(exc)},
            }
        if int(getattr(listing, "exit_code", 1)) != 0:
            detail = (str(getattr(listing, "stderr", "")) or str(getattr(listing, "stdout", "")))[:800]
            return {
                "kind": "binary_disassembly",
                "status": "error",
                "summary": f"r2 function discovery failed: {detail or 'unknown error'}",
                "payload": {
                    "mode": "decompile",
                    "backend": "r2-pdc",
                    "exit_code": int(getattr(listing, "exit_code", 1)),
                    "stderr": detail,
                },
            }
        try:
            functions = json.loads(str(getattr(listing, "stdout", "") or "[]"))
        except json.JSONDecodeError as exc:
            return {
                "kind": "binary_disassembly",
                "status": "error",
                "summary": f"r2 function listing was not valid JSON: {exc}",
                "payload": {"mode": "decompile", "backend": "r2-pdc"},
            }
        candidates = [
            {
                "name": str(item.get("name") or "")[:256],
                "address": int(item.get("addr") or 0),
                "size": max(0, int(item.get("size") or 0)),
            }
            for item in functions[:5000]
            if isinstance(item, Mapping) and str(item.get("name") or "").strip()
        ]
        requested = str(arguments.get("function") or "").strip()
        selected: list[dict[str, Any]]
        if requested:
            exact = [item for item in candidates if item["name"] == requested]
            if not exact:
                exact = [
                    item
                    for item in candidates
                    if requested.casefold() in item["name"].casefold()
                ]
            if len(exact) != 1:
                message = (
                    "no matching analyzed function"
                    if not exact
                    else "function selector matched multiple analyzed functions"
                )
                return {
                    "kind": "binary_disassembly",
                    "status": "error",
                    "summary": message,
                    "payload": {
                        "mode": "decompile",
                        "backend": "r2-pdc",
                        "requested_function": requested[:256],
                        "matches": [item["name"] for item in exact[:20]],
                    },
                }
            selected = exact
        else:
            selected = sorted(
                candidates,
                key=lambda item: (item["size"], item["name"]),
                reverse=True,
            )[: max(1, min(int(arguments.get("limit") or 3), 3))]
        if not selected:
            return {
                "kind": "binary_disassembly",
                "status": "error",
                "summary": "r2 did not analyze any functions in the binary",
                "payload": {"mode": "decompile", "backend": "r2-pdc"},
            }
        argv = [
            "r2",
            "-q",
            "-e",
            "scr.color=false",
            "-e",
            "bin.relocs.apply=true",
            "-c",
            "aaa",
        ]
        for index, item in enumerate(selected):
            argv.extend(
                (
                    "-c",
                    f"?e __NETSEC_DECOMPILE_{index}__",
                    "-c",
                    f"s {item['address']}",
                    "-c",
                    "pdc",
                )
            )
        argv.extend(("-c", "q", target))
        result = runner.run(argv, cwd=cwd)
        exit_code = int(getattr(result, "exit_code", 1))
        raw_stdout = str(getattr(result, "stdout", "") or "")
        if exit_code != 0:
            detail = (str(getattr(result, "stderr", "")) or raw_stdout)[:800]
            return {
                "kind": "binary_disassembly",
                "status": "error",
                "summary": f"r2 decompilation failed with exit code {exit_code}: {detail}",
                "payload": {
                    "mode": "decompile",
                    "backend": "r2-pdc",
                    "exit_code": exit_code,
                    "stderr": detail,
                },
            }
        parts = re.split(r"(?m)^__NETSEC_DECOMPILE_(\d+)__\s*$", raw_stdout)
        by_index: dict[int, str] = {}
        for offset in range(1, len(parts) - 1, 2):
            try:
                by_index[int(parts[offset])] = parts[offset + 1].strip()
            except ValueError:
                continue
        functions_payload: list[dict[str, Any]] = []
        truncated = False
        for index, item in enumerate(selected):
            pseudocode = by_index.get(index, "")
            bounded = pseudocode[:12000]
            truncated = truncated or len(pseudocode) > len(bounded)
            functions_payload.append(
                {
                    **item,
                    "address_hex": hex(item["address"]),
                    "representation": "pdc",
                    "pseudocode": bounded,
                    "pseudocode_truncated": len(pseudocode) > len(bounded),
                }
            )
        return {
            "kind": "binary_disassembly",
            "status": "ok",
            "summary": (
                f"decompiled {len(functions_payload)} function(s) with r2 pdc"
            ),
            "payload": {
                "mode": "decompile",
                "backend": "r2-pdc",
                "functions": functions_payload,
                "truncated": truncated,
                "stdout": raw_stdout,
                "stderr": str(getattr(result, "stderr", "") or ""),
            },
        }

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
