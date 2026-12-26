"""Reversible SSH local-forward provider for authorized cross-host pivots."""

from __future__ import annotations

import re
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from threading import RLock
from typing import Any
from urllib.parse import urlsplit

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.providers.providers import (
    ContainerProcessRunner,
    LocalProcessRunner,
)
from agent.runtime.session_scope import session_scope_id
from agent.runtime.workspace_safety import workspace_path
from agent.tools.capability_pack_support import bounded_int
from agent.tools.capability_packs import CapabilityPack


_FORWARD_LABEL = re.compile(r"^[A-Za-z0-9_.:\[\]-]{1,512}$")
_PIVOT_LABEL = re.compile(r"^[A-Za-z0-9_.@:\[\]-]{1,512}$")
_TUNNEL_PROBE = r"""
import socket, sys, time
port = int(sys.argv[1])
deadline = time.monotonic() + 2.0
while time.monotonic() < deadline:
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.settimeout(0.2)
    try:
        client.connect(("127.0.0.1", port))
        print("NETSEC_TUNNEL_LISTENING", flush=True)
        raise SystemExit(0)
    except OSError:
        time.sleep(0.05)
    finally:
        client.close()
raise SystemExit(1)
""".strip()


def _target_endpoint(arguments: Mapping[str, Any]) -> tuple[str, int, str]:
    raw = str(arguments.get("target") or "").strip()
    if not raw or any(char in raw for char in "\x00\r\n"):
        raise CapabilityArgumentError("target is required")
    candidate = raw if "://" in raw else "//" + raw
    parsed = urlsplit(candidate)
    host = str(parsed.hostname or "").strip()
    if not host or any(char in host for char in " \t\r\n\x00"):
        raise CapabilityArgumentError("target host is required and must not contain whitespace")
    port = parsed.port
    if port is None and parsed.scheme:
        port = 443 if parsed.scheme.casefold() == "https" else 80 if parsed.scheme.casefold() == "http" else None
    if port is None:
        raw_port = arguments.get("target_port")
        if isinstance(raw_port, int) and not isinstance(raw_port, bool):
            port = raw_port
    if port is None or port < 1 or port > 65535:
        raise CapabilityArgumentError(
            "target must include a host and port, or declare target_port"
        )
    canonical = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return host, port, canonical


def _workspace_path_argument(
    workspace: Path,
    arguments: Mapping[str, Any],
    name: str,
    *,
    required: bool,
) -> str:
    raw = str(arguments.get(name) or "").strip()
    if not raw:
        if required:
            raise CapabilityArgumentError(f"{name} is required")
        return ""
    path = workspace_path(workspace, raw, required=True)
    assert path is not None
    if not path.is_file():
        raise CapabilityArgumentError(f"{name} must be a workspace file")
    return path.relative_to(workspace.resolve()).as_posix()


def build_network_tunnel_pack(
    workspace: Path,
    *,
    process_runner: Any,
    process_provider: CapabilityProviderKind | None,
    probe_python_binary: str = "",
) -> CapabilityPack:
    sessions: dict[str, dict[str, Any]] = {}
    lock = RLock()

    def restoration_state(
        key: str,
        *,
        running: bool,
        listener_verified: bool,
    ) -> dict[str, Any]:
        return {
            "schema": "network_tunnel_forward",
            "tunnel_id": key,
            "running": bool(running),
            "bound": bool(running and listener_verified),
            "listener_verified": bool(listener_verified),
        }

    def status_payload(key: str, state: dict[str, Any] | None, operation: str) -> Mapping[str, Any]:
        session = state.get("session") if state else None
        running = bool(session is not None and session.alive)
        listener_verified = bool(
            running and state and state.get("listener_verified")
        )
        return {
            "kind": "network_tunnel",
            "status": "ok",
            "summary": (
                f"SSH local forward for {state.get('target') if state else key} "
                f"{operation}: running={running}, listener_verified={listener_verified}"
            ),
            "payload": {
                "tunnel_id": key,
                "operation": operation,
                "running": running,
                "local_listener": (
                    f"127.0.0.1:{state.get('local_port')}" if state else ""
                ),
                "target": str(state.get("target") or "") if state else "",
                "pivot": str(state.get("pivot") or "") if state else "",
                "listener_verified": listener_verified,
                "verification_method": (
                    str(state.get("verification_method") or "")
                    if state and running
                    else ""
                ),
                "restoration_schema": "network_tunnel_forward",
                "restoration_state": restoration_state(
                    key,
                    running=running,
                    listener_verified=listener_verified,
                ),
            },
        }

    def probe_listener(local_port: int) -> tuple[bool | None, str]:
        if isinstance(process_runner, ContainerProcessRunner):
            if str(process_runner.network_mode) == "none":
                return False, "container_network_none"
            return None, "container_process_alive"
        if not callable(getattr(process_runner, "run", None)):
            return None, "process_alive_only"
        python_binary = (
            sys.executable
            if isinstance(process_runner, LocalProcessRunner)
            else (probe_python_binary.strip() or "python3")
        )
        try:
            probe = process_runner.run(
                [python_binary, "-c", _TUNNEL_PROBE, str(local_port)],
                cwd=str(workspace),
            )
        except OSError:
            return None, "probe_unavailable"
        exit_code = int(getattr(probe, "exit_code", 1))
        stdout = str(getattr(probe, "stdout", "") or "")
        if exit_code == 0 and "NETSEC_TUNNEL_LISTENING" in stdout:
            return True, "loopback_probe"
        if exit_code == 1:
            return False, "listener_not_observed"
        return None, "probe_unavailable"

    def tunnel_handler(arguments, task, provider):
        del provider
        operation = str(arguments.get("operation") or "").strip().casefold()
        if operation not in {"start", "status", "stop"}:
            raise CapabilityArgumentError("tunnel operation must be start, status or stop")
        _host, _port, canonical_target = _target_endpoint(arguments)
        local_port = bounded_int(
            arguments,
            "local_port",
            default=0,
            minimum=1,
            maximum=65535,
        )
        pivot = str(arguments.get("pivot") or "").strip()
        if not pivot or pivot.startswith("-") or not _PIVOT_LABEL.fullmatch(pivot):
            raise CapabilityArgumentError("pivot must be a bounded SSH user@host value")
        proxy_jump = str(arguments.get("proxy_jump") or "").strip()
        if proxy_jump and (
            proxy_jump.startswith("-") or not _PIVOT_LABEL.fullmatch(proxy_jump)
        ):
            raise CapabilityArgumentError("proxy_jump must be a bounded SSH jump chain")
        task_scope = session_scope_id(task)
        key = f"{task_scope}:{canonical_target}:{local_port}:{pivot}"
        if operation in {"status", "stop"}:
            with lock:
                state = sessions.get(key)
                if operation == "stop":
                    if state is not None:
                        session = state.get("session")
                        if session is not None:
                            session.close()
                        sessions.pop(key, None)
                        state["session"] = None
                    return status_payload(key, state, operation)
                return status_payload(key, state, operation)
        with lock:
            existing = sessions.get(key)
            if existing is not None:
                session = existing.get("session")
                if session is not None and session.alive:
                    raise CapabilityArgumentError(
                        "an equivalent SSH local forward is already running; stop it first"
                    )
                if session is not None:
                    session.close()
                sessions.pop(key, None)
            opener = getattr(process_runner, "open_process", None)
            if not callable(opener):
                return {
                    "kind": "network_tunnel",
                    "status": "blocked",
                    "summary": "selected execution environment cannot keep a persistent SSH tunnel",
                    "payload": {
                        "tunnel_id": key,
                        "target": canonical_target,
                        "local_listener": f"127.0.0.1:{local_port}",
                    },
                }
            known_hosts = _workspace_path_argument(
                workspace,
                arguments,
                "known_hosts_file",
                required=True,
            )
            identity = _workspace_path_argument(
                workspace,
                arguments,
                "identity_file",
                required=False,
            )
            pivot_port = bounded_int(
                arguments,
                "pivot_port",
                default=22,
                minimum=1,
                maximum=65535,
            )
            argv = [
                "ssh",
                "-N",
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "ExitOnForwardFailure=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                f"UserKnownHostsFile={known_hosts}",
                "-o",
                "ServerAliveInterval=10",
                "-o",
                "ServerAliveCountMax=3",
                "-p",
                str(pivot_port),
            ]
            if identity:
                argv.extend(("-i", identity))
            if bool(arguments.get("identities_only", False)):
                argv.extend(("-o", "IdentitiesOnly=yes"))
            if proxy_jump:
                argv.extend(("-J", proxy_jump))
            argv.extend(
                (
                    "-L",
                    f"127.0.0.1:{local_port}:{canonical_target}",
                    pivot,
                )
            )
            try:
                session = opener(
                    argv,
                    cwd=str(workspace),
                    timeout_seconds=3,
                    output_limit=128_000,
                )
            except OSError as exc:
                return {
                    "kind": "network_tunnel",
                    "status": "error",
                    "summary": f"SSH tunnel could not start: {type(exc).__name__}",
                    "payload": {
                        "tunnel_id": key,
                        "target": canonical_target,
                        "error": str(exc)[:1200],
                    },
                }
            deadline = time.monotonic() + 1.0
            diagnostics = ""
            while time.monotonic() < deadline and session.alive:
                raw = session.receive(timeout_seconds=0.2)
                if raw:
                    diagnostics = (
                        diagnostics + raw.decode("utf-8", errors="replace")
                    )[-4000:]
            if not session.alive:
                raw = session.receive(timeout_seconds=0.1)
                if raw:
                    diagnostics = (
                        diagnostics + raw.decode("utf-8", errors="replace")
                    )[-4000:]
                session.close()
                return {
                    "kind": "network_tunnel",
                    "status": "error",
                    "summary": "SSH tunnel exited before the local forward became active",
                    "payload": {
                        "tunnel_id": key,
                        "target": canonical_target,
                        "local_listener": f"127.0.0.1:{local_port}",
                        "diagnostics": diagnostics,
                    },
                }
            state = {
                "session": session,
                "target": canonical_target,
                "local_port": local_port,
                "pivot": pivot,
                "diagnostics": diagnostics,
            }
            listener_verified, verification_method = probe_listener(local_port)
            state["listener_verified"] = listener_verified is True
            state["verification_method"] = verification_method
            if listener_verified is False or not session.alive:
                session.close()
                return {
                    "kind": "network_tunnel",
                    "status": "error",
                    "summary": (
                        "SSH process started but the loopback forward listener "
                        "could not be verified"
                    ),
                    "payload": {
                        "tunnel_id": key,
                        "target": canonical_target,
                        "local_listener": f"127.0.0.1:{local_port}",
                        "listener_verified": False,
                        "verification_method": verification_method,
                    },
                }
            sessions[key] = state
        return status_payload(key, state, operation)

    def cleanup_tunnels() -> None:
        with lock:
            states = tuple(sessions.values())
            sessions.clear()
        for state in states:
            try:
                session = state.get("session")
                if session is not None:
                    session.close()
            except Exception:  # noqa: BLE001 - cleanup must close every tunnel
                continue

    capability = CapabilityDescriptor(
        capability_id="network.tunnel.forward",
        domains=("network", "pivot", "adversarial", "pentesting"),
        description=(
            "Start, inspect or stop an exit-on-forward-failure SSH local TCP forward "
            "from a loopback port to an authorized target through one pivot host. "
            "Only workspace-known-hosts and optional workspace identity files are accepted."
        ),
        input_schema={
            "operation": {"type": "string", "required": True, "enum": ["start", "status", "stop"]},
            "target": {"type": "string", "required": True},
            "target_port": {"type": "integer", "required": False, "minimum": 1, "maximum": 65535},
            "local_port": {"type": "integer", "required": True, "minimum": 1, "maximum": 65535},
            "pivot": {"type": "string", "required": True},
            "pivot_port": {"type": "integer", "required": False, "minimum": 1, "maximum": 65535},
            "known_hosts_file": {"type": "string", "required": True},
            "identity_file": {"type": "string", "required": False},
            "proxy_jump": {"type": "string", "required": False},
            "identities_only": {"type": "boolean", "required": False},
        },
        requires_scope=True,
        scope_type="network",
        effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
        supports_cleanup=True,
        risk="high",
        provider_chain=(
            CapabilityProviderKind.CONTAINER_PROCESS,
            CapabilityProviderKind.NATIVE_PROCESS,
        ),
        metadata={
            "binary": "ssh",
            "implicit_session": True,
            "effect_policy": {
                "argument": "operation",
                "default_effect": "external_side_effect",
                "rules": [{"values": ["status"], "effect_class": "read_only"}],
            },
        },
    )
    provider = process_provider or CapabilityProviderKind.NATIVE_PROCESS
    handlers = (
        {"network.tunnel.forward": {provider: tunnel_handler}}
        if callable(getattr(process_runner, "open_process", None))
        else {}
    )
    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="network-pivot",
            domains=("network", "pivot", "adversarial", "pentesting"),
            description="Reversible SSH local-forward pivoting for authorized multi-host chains.",
            capabilities=(capability,),
        ),
        {},
        capability_handlers=handlers,
        cleanup=cleanup_tunnels,
    )


__all__ = ["build_network_tunnel_pack"]
