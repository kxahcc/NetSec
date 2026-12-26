"""Typed JSON transport for running Python providers in a remote workspace."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from netsec_runtime_v3_contracts import CapabilityProviderKind, TaskSpec
from agent.kernel.errors import ToolTimeoutError


RESULT_MARKER = "NETSEC_REMOTE_CAPABILITY_RESULT="
SCHEMA_VERSION = "netsec.runtime_v3_remote_capability/1"


def encode_transport_value(value: Any) -> Any:
    """Encode Python/Pydantic values into deterministic JSON-safe values."""

    if isinstance(value, bytes):
        return {"__netsec_bytes__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, bytearray):
        return {"__netsec_bytes__": base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, Path):
        return {"__netsec_path__": str(value)}
    if isinstance(value, BaseModel):
        return encode_transport_value(value.model_dump(mode="json"))
    if isinstance(value, Enum):
        return encode_transport_value(value.value)
    if isinstance(value, Mapping):
        return {
            str(key): encode_transport_value(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [encode_transport_value(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def decode_transport_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        if set(value) == {"__netsec_bytes__"} and isinstance(value["__netsec_bytes__"], str):
            return base64.b64decode(value["__netsec_bytes__"].encode("ascii"))
        if set(value) == {"__netsec_path__"} and isinstance(value["__netsec_path__"], str):
            return value["__netsec_path__"]
        return {str(key): decode_transport_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [decode_transport_value(item) for item in value]
    return value


class RemotePythonRuntimeProvider:
    """Execute a declared Python-runtime handler inside the selected SSH VM."""

    def __init__(
        self,
        *,
        runner: Any,
        workspace: Path,
        python_binary: str,
        capability_id: str,
    ) -> None:
        self.runner = runner
        self.workspace = workspace
        self.python_binary = python_binary
        self.capability_id = capability_id

    def _error(self, *, summary: str, error_code: str = "capability_unavailable", details: str = "") -> dict[str, Any]:
        return {
            "kind": "remote_capability_error",
            "status": "blocked" if error_code == "capability_unavailable" else "error",
            "error_code": error_code,
            "retryable": error_code in {"timeout", "transport_error"},
            "summary": summary[:4000],
            "payload": {
                "transport": "ssh_remote",
                "remote_capability_worker": True,
                **({"detail": details[:1200]} if details else {}),
            },
        }

    def __call__(
        self,
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        if provider is not CapabilityProviderKind.PYTHON_RUNTIME:
            return self._error(summary="remote provider requires python_runtime provider")
        if not getattr(self.runner, "remote_workspace", ""):
            return self._error(summary="selected process runner is not a remote SSH workspace")
        request = {
            "schema_version": SCHEMA_VERSION,
            "capability_id": self.capability_id,
            "arguments": encode_transport_value(arguments),
            "task": encode_transport_value(task.model_dump(mode="json")),
        }
        try:
            completed = self.runner.run(
                [self.python_binary, "-m", "agent.tools.remote_capability_worker"],
                cwd=str(self.workspace),
                input_text=json.dumps(request, ensure_ascii=False, separators=(",", ":")),
            )
        except ToolTimeoutError:
            raise
        except OSError as exc:
            return self._error(
                summary=f"remote capability worker transport failed: {type(exc).__name__}",
                error_code="transport_error",
                details=str(exc),
            )
        if int(completed.exit_code) != 0:
            detail = str(completed.stderr or completed.stdout or "").strip()
            return self._error(
                summary="remote capability worker could not run the declared provider",
                details=detail[-1200:],
            )
        marker = str(completed.stdout or "").rfind(RESULT_MARKER)
        if marker < 0:
            return self._error(
                summary="remote capability worker returned no structured result",
                error_code="tool_crashed",
                details=str(completed.stderr or completed.stdout or "")[-1200:],
            )
        encoded = str(completed.stdout or "")[marker + len(RESULT_MARKER) :].splitlines()[0]
        try:
            envelope = json.loads(encoded)
        except json.JSONDecodeError as exc:
            return self._error(
                summary="remote capability worker returned invalid JSON",
                error_code="tool_crashed",
                details=str(exc),
            )
        if not isinstance(envelope, Mapping) or envelope.get("ok") is not True:
            error = envelope.get("error") if isinstance(envelope, Mapping) else {}
            if not isinstance(error, Mapping):
                error = {}
            return self._error(
                summary=str(error.get("message") or "remote capability failed"),
                error_code=str(error.get("error_code") or "tool_crashed"),
                details=str(error.get("detail") or ""),
            )
        result = decode_transport_value(envelope.get("result"))
        if not isinstance(result, Mapping):
            return self._error(
                summary="remote capability worker returned a non-object observation",
                error_code="tool_crashed",
            )
        return dict(result)


__all__ = [
    "RESULT_MARKER",
    "SCHEMA_VERSION",
    "RemotePythonRuntimeProvider",
    "decode_transport_value",
    "encode_transport_value",
]
