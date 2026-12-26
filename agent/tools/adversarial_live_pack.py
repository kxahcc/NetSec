"""Live telemetry ingestion, loopback callback simulation and reversible tunnels."""

from __future__ import annotations

import json
import socket
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from threading import RLock
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.providers.providers import LocalProcessRunner
from agent.runtime.session_scope import session_scope_id
from agent.runtime.workspace_safety import workspace_path
from agent.tools.adversarial_telemetry_summary import summarize_adversarial_jsonl
from agent.tools.capability_pack_support import bounded_int
from agent.tools.capability_packs import CapabilityPack


TELEMETRY_CHUNK_MAX_BYTES = 4 * 1024 * 1024
CALLBACK_PAYLOAD_MAX_BYTES = 1024 * 1024
CALLBACK_MARKER = "NETSEC_CALLBACK="
_CALLBACK_SCRIPT = r"""
import hashlib, json, socket, sys, time
maximum = max(1, min(int(sys.argv[2]), 1048576))
timeout = max(1.0, min(float(sys.argv[3]), 300.0))
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", int(sys.argv[1])))
server.listen(1)
server.settimeout(timeout)
print("NETSEC_CALLBACK=" + json.dumps({"event": "listening", "port": server.getsockname()[1]}), flush=True)
try:
    connection, peer = server.accept()
    connection.settimeout(2.0)
    chunks = []
    total = 0
    deadline = time.monotonic() + 5.0
    while total < maximum and time.monotonic() < deadline:
        chunk = connection.recv(min(65536, maximum - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    connection.close()
    raw = b"".join(chunks)
    print("NETSEC_CALLBACK=" + json.dumps({
        "event": "received",
        "peer": peer[0],
        "peer_port": peer[1],
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "reached_limit": len(raw) >= maximum,
    }), flush=True)
except socket.timeout:
    print("NETSEC_CALLBACK=" + json.dumps({"event": "timeout"}), flush=True)
finally:
    server.close()
""".strip()


def _file_path(workspace: Path, value: Any, *, label: str) -> tuple[Path, str]:
    path = workspace_path(workspace, value, required=True)
    assert path is not None
    if not path.is_file():
        raise CapabilityArgumentError(f"{label} must be a workspace file")
    return path, path.relative_to(workspace.resolve()).as_posix()


def tail_adversarial_telemetry(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    path, relative = _file_path(workspace, arguments.get("path"), label="telemetry path")
    maximum = bounded_int(
        arguments,
        "max_bytes",
        default=1024 * 1024,
        minimum=1024,
        maximum=TELEMETRY_CHUNK_MAX_BYTES,
    )
    limit = bounded_int(
        arguments,
        "limit",
        default=10_000,
        minimum=1,
        maximum=100_000,
    )
    file_size = path.stat().st_size
    requested_offset = arguments.get("offset")
    rotated = False
    if isinstance(requested_offset, int) and not isinstance(requested_offset, bool):
        if requested_offset < 0:
            raise CapabilityArgumentError("offset must be non-negative")
        if requested_offset > file_size:
            start = 0
            rotated = True
        else:
            start = requested_offset
    else:
        start = 0
    with path.open("rb") as stream:
        if not (
            isinstance(requested_offset, int)
            and not isinstance(requested_offset, bool)
        ) and file_size > maximum:
            anchor = file_size - maximum
            previous = b""
            if anchor > 0:
                stream.seek(anchor - 1)
                previous = stream.read(1)
            if previous == b"\n":
                start = anchor
            else:
                stream.seek(anchor)
                probe = stream.read(maximum + 1)
                newline = probe.find(b"\n")
                if newline < 0:
                    return {
                        "kind": "adversarial_telemetry",
                        "status": "error",
                        "summary": (
                            "telemetry tail window contains no complete JSONL line; "
                            "increase max_bytes"
                        ),
                        "payload": {
                            "source_mode": "file_tail",
                            "path": relative,
                            "event_count": 0,
                            "cursor": {
                                "offset": anchor,
                                "file_size": file_size,
                                "rotated": False,
                                "read_truncated": True,
                                "line_exceeds_max_bytes": True,
                                "max_bytes": maximum,
                            },
                        },
                    }
                start = anchor + newline + 1
        stream.seek(start)
        raw_window = stream.read(maximum + 1)
    has_more_bytes = len(raw_window) > maximum
    window = raw_window[:maximum]
    pending_partial_bytes = 0
    if has_more_bytes:
        newline_end = window.rfind(b"\n") + 1
        if newline_end <= 0:
            return {
                "kind": "adversarial_telemetry",
                "status": "error",
                "summary": (
                    "telemetry JSONL line exceeds max_bytes; increase max_bytes"
                ),
                "payload": {
                    "source_mode": "file_tail",
                    "path": relative,
                    "event_count": 0,
                    "cursor": {
                        "offset": start,
                        "file_size": file_size,
                        "rotated": rotated,
                        "read_truncated": True,
                        "line_exceeds_max_bytes": True,
                        "max_bytes": maximum,
                    },
                },
            }
        payload = window[:newline_end]
    elif window.endswith(b"\n"):
        payload = window
    else:
        newline_end = window.rfind(b"\n") + 1
        trailing = window[newline_end:]
        trailing_is_json = False
        if not trailing.strip():
            trailing_is_json = True
        else:
            try:
                trailing_value = json.loads(trailing.decode("utf-8"))
                trailing_is_json = isinstance(trailing_value, Mapping)
            except (UnicodeDecodeError, json.JSONDecodeError):
                trailing_is_json = False
        if trailing_is_json:
            payload = window
        else:
            payload = window[:newline_end]
            pending_partial_bytes = len(trailing)
    next_offset = start + len(payload)
    read_truncated = next_offset < file_size
    summary = summarize_adversarial_jsonl(
        payload.decode("utf-8", errors="replace"),
        limit=limit,
    )
    result_payload = dict(summary.get("payload") or {})
    result_payload.update(
        {
            "source_mode": "file_tail",
            "path": relative,
            "cursor": {
                "offset": next_offset,
                "file_size": file_size,
                "rotated": rotated,
                "read_truncated": read_truncated,
                "pending_partial_bytes": pending_partial_bytes,
                "remaining_bytes": max(0, file_size - next_offset),
                "max_bytes": maximum,
            },
            "truncated_input": bool(
                result_payload.get("truncated_input")
                or read_truncated
                or pending_partial_bytes
            ),
        }
    )
    summary["payload"] = result_payload
    return summary


def capture_unix_telemetry_socket(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    socket_path = workspace_path(
        workspace,
        arguments.get("socket_path"),
        required=True,
    )
    assert socket_path is not None
    relative = socket_path.relative_to(workspace.resolve()).as_posix()
    timeout_seconds = bounded_int(
        arguments,
        "timeout_seconds",
        default=2,
        minimum=1,
        maximum=30,
    )
    maximum = bounded_int(
        arguments,
        "max_bytes",
        default=1024 * 1024,
        minimum=1024,
        maximum=TELEMETRY_CHUNK_MAX_BYTES,
    )
    limit = bounded_int(
        arguments,
        "limit",
        default=10_000,
        minimum=1,
        maximum=100_000,
    )
    if not hasattr(socket, "AF_UNIX"):
        return {
            "kind": "adversarial_telemetry",
            "status": "error",
            "summary": "Unix-domain telemetry sockets are unsupported on this platform",
            "payload": {
                "source_mode": "unix_socket",
                "socket_path": relative,
                "event_count": 0,
            },
        }
    data = bytearray()
    read_truncated = False
    deadline = time.monotonic() + timeout_seconds
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(max(0.1, timeout_seconds))
            client.connect(str(socket_path))
            while len(data) <= maximum and time.monotonic() < deadline:
                remaining = min(65536, (maximum + 1) - len(data))
                if remaining <= 0:
                    break
                client.settimeout(max(0.05, deadline - time.monotonic()))
                try:
                    chunk = client.recv(remaining)
                except socket.timeout:
                    break
                if not chunk:
                    break
                data.extend(chunk)
    except OSError as exc:
        return {
            "kind": "adversarial_telemetry",
            "status": "error",
            "summary": f"telemetry socket capture failed: {type(exc).__name__}",
            "payload": {
                "source_mode": "unix_socket",
                "socket_path": relative,
                "event_count": 0,
                "error": str(exc)[:1200],
            },
        }
    if len(data) > maximum:
        read_truncated = True
        del data[maximum:]
    summary = summarize_adversarial_jsonl(
        bytes(data).decode("utf-8", errors="replace"),
        limit=limit,
    )
    result_payload = dict(summary.get("payload") or {})
    result_payload.update(
        {
            "source_mode": "unix_socket",
            "socket_path": relative,
            "captured_bytes": len(data),
            "truncated_input": bool(
                result_payload.get("truncated_input") or read_truncated
            ),
        }
    )
    summary["payload"] = result_payload
    return summary


def _parse_callback_events(raw: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line in raw.splitlines():
        if not line.startswith(CALLBACK_MARKER):
            continue
        try:
            value = json.loads(line[len(CALLBACK_MARKER) :])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            events.append(value)
    return events


def _callback_restoration_state(listener_id: str, *, running: bool) -> dict[str, Any]:
    return {
        "schema": "adversarial_callback_listener",
        "listener_id": listener_id,
        "running": bool(running),
        "bound": bool(running),
    }


def build_adversarial_live_pack(
    workspace: Path,
    *,
    process_runner: Any,
    process_provider: CapabilityProviderKind | None,
) -> CapabilityPack:
    listeners: dict[str, dict[str, Any]] = {}
    listener_lock = RLock()

    def drain_listener(state: dict[str, Any], timeout_seconds: float = 0.05) -> bool:
        session = state.get("session")
        if session is None:
            return False
        raw = session.receive(timeout_seconds=timeout_seconds)
        if not raw:
            return False
        text = raw.decode("utf-8", errors="replace")
        state["diagnostics"] = (str(state.get("diagnostics") or "") + text)[-8000:]
        buffered = str(state.get("event_buffer") or "") + text
        lines = buffered.splitlines(keepends=True)
        if lines and not lines[-1].endswith(("\n", "\r")):
            state["event_buffer"] = lines.pop()[-8000:]
        else:
            state["event_buffer"] = ""
        if lines:
            for event in _parse_callback_events("".join(lines)):
                kind = str(event.get("event") or "")
                if kind == "listening":
                    state["port"] = int(event.get("port") or 0)
                    state["listening"] = True
                elif kind == "received":
                    state["received"] = {
                        "peer": str(event.get("peer") or "")[:200],
                        "peer_port": event.get("peer_port"),
                        "bytes": int(event.get("bytes") or 0),
                        "sha256": str(event.get("sha256") or "")[:64],
                        "reached_limit": bool(event.get("reached_limit", False)),
                    }
                    state["listening"] = False
                elif kind == "timeout":
                    state["timed_out"] = True
                    state["listening"] = False
        return True

    def listener_id(arguments: Mapping[str, Any]) -> str:
        raw = str(arguments.get("listener_id") or "default").strip() or "default"
        if any(char in raw for char in "\x00\r\n") or len(raw) > 80:
            raise CapabilityArgumentError("listener_id must be a bounded portable label")
        return raw

    def callback_response(
        state: dict[str, Any] | None,
        *,
        listener: str,
        operation: str,
    ) -> Mapping[str, Any]:
        session = state.get("session") if state else None
        running = bool(session is not None and session.alive)
        listening = bool(state and state.get("listening") and running)
        port = int(state.get("port") or 0) if state else 0
        received = state.get("received") if state else None
        return {
            "kind": "adversarial_callback",
            "status": "ok",
            "summary": (
                f"callback listener {listener} {operation}: "
                f"running={running}, listening={listening}, port={port or 'none'}"
            ),
            "payload": {
                "listener_id": listener,
                "operation": operation,
                "running": running,
                "listening": listening,
                "port": port,
                "received": received,
                "timed_out": bool(state.get("timed_out")) if state else False,
                "restoration_schema": "adversarial_callback_listener",
                "restoration_state": _callback_restoration_state(
                    listener,
                    running=running,
                ),
            },
        }

    def callback_handler(arguments, task, provider):
        del provider
        operation = str(arguments.get("operation") or "").strip().casefold()
        if operation not in {"start", "status", "wait", "stop"}:
            raise CapabilityArgumentError(
                "callback listener operation must be start, status, wait or stop"
            )
        listener = listener_id(arguments)
        key = f"{session_scope_id(task)}:{listener}"
        if operation in {"status", "wait", "stop"}:
            with listener_lock:
                state = listeners.get(key)
                if state is not None:
                    if operation == "wait":
                        deadline = time.monotonic() + bounded_int(
                            arguments,
                            "wait_seconds",
                            default=1,
                            minimum=1,
                            maximum=10,
                        )
                        while time.monotonic() < deadline:
                            drain_listener(
                                state,
                                timeout_seconds=max(
                                    0.01,
                                    deadline - time.monotonic(),
                                ),
                            )
                            session = state.get("session")
                            if (
                                state.get("received") is not None
                                or state.get("timed_out")
                                or session is None
                                or not session.alive
                            ):
                                break
                    else:
                        drain_listener(state, timeout_seconds=0.05)
                if operation == "stop" and state is not None:
                    session = state.get("session")
                    if session is not None:
                        session.close()
                    listeners.pop(key, None)
                    drain_listener(state, 0.05)
                response_state = dict(state) if state is not None else None
            if operation == "stop":
                if response_state is not None:
                    response_state["session"] = None
                    response_state["running"] = False
                return {
                    "kind": "adversarial_callback",
                    "status": "ok",
                    "summary": f"callback listener {listener} stopped",
                    "payload": {
                        "listener_id": listener,
                        "operation": operation,
                        "running": False,
                        "listening": False,
                        "port": int((response_state or {}).get("port") or 0),
                        "received": (response_state or {}).get("received"),
                        "restoration_schema": "adversarial_callback_listener",
                        "restoration_state": _callback_restoration_state(
                            listener,
                            running=False,
                        ),
                    },
                }
            return callback_response(response_state, listener=listener, operation=operation)
        with listener_lock:
            existing = listeners.get(key)
            if existing is not None and existing.get("session") is not None:
                session = existing["session"]
                if session.alive:
                    raise CapabilityArgumentError(
                        f"callback listener {listener!r} is already running"
                    )
                existing["session"].close()
                listeners.pop(key, None)
            opener = getattr(process_runner, "open_process", None)
            if not callable(opener):
                return {
                    "kind": "adversarial_callback",
                    "status": "blocked",
                    "summary": "selected environment cannot keep a callback listener process",
                    "payload": {"listener_id": listener, "operation": operation},
                }
            requested_port = bounded_int(
                arguments,
                "listen_port",
                default=0,
                minimum=0,
                maximum=65535,
            )
            maximum_bytes = bounded_int(
                arguments,
                "max_bytes",
                default=65536,
                minimum=1,
                maximum=CALLBACK_PAYLOAD_MAX_BYTES,
            )
            accept_timeout = bounded_int(
                arguments,
                "accept_timeout_seconds",
                default=30,
                minimum=1,
                maximum=300,
            )
            python_binary = (
                sys.executable
                if isinstance(process_runner, LocalProcessRunner)
                else "python3"
            )
            argv = [
                python_binary,
                "-u",
                "-c",
                _CALLBACK_SCRIPT,
                str(requested_port),
                str(maximum_bytes),
                str(accept_timeout),
            ]
            try:
                session = opener(
                    argv,
                    cwd=str(workspace),
                    timeout_seconds=3,
                    output_limit=256_000,
                )
            except OSError as exc:
                return {
                    "kind": "adversarial_callback",
                    "status": "error",
                    "summary": f"callback listener process could not start: {type(exc).__name__}",
                    "payload": {"listener_id": listener, "error": str(exc)[:1200]},
                }
            state = {
                "session": session,
                "listening": False,
                "port": requested_port,
                "received": None,
                "timed_out": False,
                "diagnostics": "",
            }
            listeners[key] = state
            listen_deadline = time.monotonic() + 3.0
            while (
                time.monotonic() < listen_deadline
                and session.alive
                and not state.get("listening")
            ):
                drain_listener(
                    state,
                    timeout_seconds=max(0.01, listen_deadline - time.monotonic()),
                )
            if not state.get("port") or not session.alive:
                session.close()
                listeners.pop(key, None)
                return {
                    "kind": "adversarial_callback",
                    "status": "error",
                    "summary": "callback listener did not report a bound loopback port",
                    "payload": {
                        "listener_id": listener,
                        "diagnostics": str(state.get("diagnostics") or "")[-2000:],
                    },
                }
        return callback_response(state, listener=listener, operation=operation)

    def cleanup_listeners() -> None:
        with listener_lock:
            states = tuple(listeners.values())
            listeners.clear()
        for state in states:
            try:
                session = state.get("session")
                if session is not None:
                    session.close()
            except Exception:  # noqa: BLE001 - cleanup must close every listener
                continue

    capabilities = [
        CapabilityDescriptor(
            capability_id="adversarial.telemetry.tail",
            domains=("adversarial", "telemetry", "detection", "timeline"),
            description=(
                "Incrementally read a bounded slice of a workspace JSONL, Suricata "
                "EVE or Zeek log and return normalized events plus the next byte offset."
            ),
            input_schema={
                "path": {"type": "string", "required": True},
                "offset": {"type": "integer", "required": False, "minimum": 0},
                "max_bytes": {"type": "integer", "required": False, "minimum": 1024, "maximum": TELEMETRY_CHUNK_MAX_BYTES},
                "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": 100_000},
            },
            scope_type="workspace",
            effect_class=EffectClass.READ_ONLY,
            supports_cleanup=False,
            risk="low",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        ),
        CapabilityDescriptor(
            capability_id="adversarial.telemetry.socket",
            domains=("adversarial", "telemetry", "detection"),
            description=(
                "Capture a bounded time slice from a workspace-mounted Unix-domain "
                "Suricata/Zeek telemetry socket and normalize the received JSONL events."
            ),
            input_schema={
                "socket_path": {"type": "string", "required": True},
                "timeout_seconds": {"type": "integer", "required": False, "minimum": 1, "maximum": 30},
                "max_bytes": {"type": "integer", "required": False, "minimum": 1024, "maximum": TELEMETRY_CHUNK_MAX_BYTES},
                "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": 100_000},
            },
            scope_type="workspace",
            effect_class=EffectClass.READ_ONLY,
            supports_cleanup=False,
            risk="low",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
        ),
        CapabilityDescriptor(
            capability_id="adversarial.callback.listener",
            domains=("adversarial", "callback", "detection"),
            description=(
                "Start, inspect, wait for or stop a one-shot loopback callback listener "
                "for authorized telemetry and detection validation. Received bytes are "
                "hashed and never executed."
            ),
            input_schema={
                "operation": {"type": "string", "required": True, "enum": ["start", "status", "wait", "stop"]},
                "listener_id": {"type": "string", "required": False},
                "listen_port": {"type": "integer", "required": False, "minimum": 0, "maximum": 65535},
                "accept_timeout_seconds": {"type": "integer", "required": False, "minimum": 1, "maximum": 300},
                "max_bytes": {"type": "integer", "required": False, "minimum": 1, "maximum": CALLBACK_PAYLOAD_MAX_BYTES},
                "wait_seconds": {"type": "integer", "required": False, "minimum": 1, "maximum": 10},
            },
            scope_type="workspace",
            effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
            supports_cleanup=True,
            risk="medium",
            provider_chain=(
                CapabilityProviderKind.CONTAINER_PROCESS,
                CapabilityProviderKind.NATIVE_PROCESS,
            ),
            metadata={
                "implicit_session": True,
                **(
                    {"binary": "python3"}
                    if not isinstance(process_runner, LocalProcessRunner)
                    else {}
                ),
                "effect_policy": {
                    "argument": "operation",
                    "default_effect": "external_side_effect",
                    "rules": [
                        {
                            "values": ["status", "wait"],
                            "effect_class": "read_only",
                        }
                    ],
                },
            },
        ),
    ]
    provider = process_provider or CapabilityProviderKind.NATIVE_PROCESS
    handlers: dict[str, dict[CapabilityProviderKind, Any]] = {
        "adversarial.telemetry.tail": {
            CapabilityProviderKind.PYTHON_RUNTIME: (
                lambda arguments, task, _provider: tail_adversarial_telemetry(
                    arguments,
                    workspace,
                )
            )
        },
        "adversarial.telemetry.socket": {
            CapabilityProviderKind.PYTHON_RUNTIME: (
                lambda arguments, task, _provider: capture_unix_telemetry_socket(
                    arguments,
                    workspace,
                )
            )
        },
    }
    if callable(getattr(process_runner, "open_process", None)):
        handlers["adversarial.callback.listener"] = {provider: callback_handler}
    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="adversarial-live",
            domains=("adversarial", "telemetry", "detection", "callback"),
            description="Incremental telemetry ingestion and bounded loopback callback simulation.",
            capabilities=tuple(capabilities),
        ),
        {},
        capability_handlers=handlers,
        cleanup=cleanup_listeners,
    )


__all__ = [
    "build_adversarial_live_pack",
    "capture_unix_telemetry_socket",
    "tail_adversarial_telemetry",
]
