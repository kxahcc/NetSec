"""Stdio worker that runs one declared Python capability provider in this VM."""

from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import CapabilityProviderKind, TaskSpec

from agent.kernel.arguments import CapabilityArgumentError
from agent.kernel.errors import ToolTimeoutError
from agent.tools.remote_python_runtime import (
    RESULT_MARKER,
    SCHEMA_VERSION,
    decode_transport_value,
    encode_transport_value,
)


def _write_result(payload: dict[str, Any]) -> None:
    print(RESULT_MARKER + json.dumps(payload, ensure_ascii=False, separators=(",", ":")))


def _error_envelope(
    *,
    error_code: str,
    message: str,
    detail: str = "",
) -> dict[str, Any]:
    return {
        "ok": False,
        "schema_version": SCHEMA_VERSION,
        "error": {
            "error_code": error_code,
            "message": message[:4000],
            **({"detail": detail[-1200:]} if detail else {}),
        },
    }


def execute_request(request: dict[str, Any]) -> dict[str, Any]:
    if request.get("schema_version") != SCHEMA_VERSION:
        return _error_envelope(
            error_code="invalid_argument",
            message="unsupported remote capability request schema",
        )
    capability_id = str(request.get("capability_id") or "").strip()
    if not capability_id:
        return _error_envelope(
            error_code="invalid_argument",
            message="remote capability request is missing capability_id",
        )
    try:
        task = TaskSpec.model_validate(decode_transport_value(request.get("task")))
        arguments = decode_transport_value(request.get("arguments") or {})
        if not isinstance(arguments, dict):
            raise CapabilityArgumentError("remote capability arguments must be an object")
        from agent.tools.domain_packs import build_domain_pack_registry

        workspace = Path.cwd().resolve()
        registry = build_domain_pack_registry(
            workspace=workspace,
            workspace_runtime_local=True,
        )
        try:
            captured = io.StringIO()
            with contextlib.redirect_stdout(captured):
                result = registry.invoke_provider_handler(
                    capability_id=capability_id,
                    arguments=arguments,
                    task=task,
                    provider=CapabilityProviderKind.PYTHON_RUNTIME,
                )
        finally:
            registry.cleanup_runtime()
    except (ModuleNotFoundError, ImportError) as exc:
        return _error_envelope(
            error_code="capability_unavailable",
            message=f"remote Python dependency is unavailable: {exc}",
            detail=str(exc),
        )
    except CapabilityArgumentError as exc:
        return _error_envelope(
            error_code="invalid_argument",
            message=str(exc),
        )
    except ToolTimeoutError as exc:
        return _error_envelope(
            error_code="timeout",
            message=str(exc) or "remote capability timed out",
        )
    except Exception as exc:  # noqa: BLE001 - worker boundary must return structured failure
        return _error_envelope(
            error_code="tool_crashed",
            message=f"remote capability handler failed: {type(exc).__name__}: {exc}",
        )
    return {
        "ok": True,
        "schema_version": SCHEMA_VERSION,
        "result": encode_transport_value(result),
    }


def main() -> int:
    try:
        raw = sys.stdin.read()
        request = json.loads(raw)
        if not isinstance(request, dict):
            raise ValueError("request must be an object")
    except Exception as exc:  # noqa: BLE001 - malformed stdin is a structured failure
        _write_result(
            _error_envelope(
                error_code="invalid_argument",
                message=f"invalid remote capability request: {type(exc).__name__}",
            )
        )
        return 2
    _write_result(execute_request(request))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
