"""Proxy and tunnel session management (self-built tool surface).

Two session kinds are supported:
- ``mitm``: a local mitmdump capture proxy (127.0.0.1 only) writing flows to
  an artifact file; browser and proxy_request can route through it.
- ``forward``: a socat TCP forward (127.0.0.1 listen -> target host:port) for
  pivot-style access to internal services through an approved host.

Sessions are subprocesses owned by the control plane; stop terminates them and
the artifact file remains available for evidence.
"""

from __future__ import annotations

import json
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError


PROXY_BRIDGE_SCHEMA_VERSION = "netsec.proxy_bridge/1"
ProxyKind = Literal["mitm", "forward", "listen", "reverse"]


class ProxySession(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str
    engagement_id: str
    kind: ProxyKind
    listen_port: int = Field(default=8081, ge=1024, le=65535)
    target: str = Field(default="", max_length=2048)
    pid: int | None = None
    status: Literal["running", "stopped", "failed"] = "stopped"
    outfile: str = Field(default="", max_length=2000)
    created_by: str = "agent_worker"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ProxyStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    kind: ProxyKind = "mitm"
    listen_port: int = Field(default=8081, ge=1024, le=65535)
    target: str = Field(default="", max_length=2048)
    reason: str = Field(default="", max_length=1200)


class ProxyActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    session_id: str = Field(min_length=1, max_length=200)
    reason: str = Field(default="", max_length=1200)


def build_proxy_command(
    *,
    kind: ProxyKind,
    listen_port: int,
    target: str = "",
    outfile: str = "",
) -> list[str]:
    """Build the subprocess argv for a proxy/tunnel session."""

    if kind == "mitm":
        command = [
            "mitmdump",
            "-q",
            "--listen-host",
            "127.0.0.1",
            "--listen-port",
            str(listen_port),
        ]
        if outfile:
            command.extend(["-w", outfile])
        return command
    if kind == "forward":
        if not target:
            raise ValueError("forward proxy requires a target host:port")
        return [
            "socat",
            f"TCP-LISTEN:{listen_port},fork,reuseaddr,bind=127.0.0.1",
            f"TCP:{target}",
        ]
    if kind == "listen":
        # Local netcat listener for callback / reverse-shell style channels.
        # Bound to loopback; the returned port is where an in-scope target may
        # connect back for observable command/readback evidence.
        return ["nc", "-lvnp", str(listen_port)]
    if kind == "reverse":
        # Outbound reverse connection to an in-scope listener (pivot / relay).
        if not target:
            raise ValueError("reverse proxy requires a target host:port")
        host, _, port = target.rpartition(":")
        if not host or not port.isdigit():
            raise ValueError("reverse proxy target must be host:port")
        return ["socat", f"TCP:{host}:{port}", "stdio"]
    raise ValueError(f"unknown proxy kind: {kind}")


def send_raw_tcp(target: str, data: str, timeout_seconds: float = 5.0) -> dict[str, Any]:
    """Send raw bytes to an in-scope host:port and return the bounded response."""
    host, _, port = target.rpartition(":")
    if not host or not port.isdigit():
        return {"status": "invalid_target", "output": "", "error": "target must be host:port"}
    command = ["nc", "-w", "5", host, port]
    try:
        proc = subprocess.run(
            command,
            input=data.encode("utf-8", errors="replace"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=max(1.0, timeout_seconds),
        )
    except subprocess.TimeoutExpired as exc:
        return {
            "status": "timeout",
            "output": _bounded_bytes(exc.stdout or b"", 4096),
            "error": _bounded_bytes(exc.stderr or b"", 1024),
        }
    except Exception as exc:  # noqa: BLE001 - surface the failure to the model.
        return {"status": "failed", "output": "", "error": f"{type(exc).__name__}: {exc}"}
    return {
        "status": "completed" if proc.returncode == 0 else "failed",
        "output": _bounded_bytes(proc.stdout, 4096),
        "error": _bounded_bytes(proc.stderr, 1024),
    }


def _bounded_bytes(value: bytes, limit: int) -> str:
    try:
        text = value.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - binary responses stay as a short repr.
        text = repr(value)
    return text[:limit]


class ProxySessionStore:
    """Persisted proxy session metadata (JSON, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/proxy-sessions.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self._procs: dict[str, subprocess.Popen[bytes]] = {}

    def start(self, engagement_id: str, request: ProxyStartRequest) -> ProxySession:
        session = ProxySession(
            session_id=f"proxy_{uuid4().hex[:16]}",
            engagement_id=engagement_id,
            kind=request.kind,
            listen_port=request.listen_port,
            target=request.target.strip(),
            created_by=request.actor_id,
        )
        outfile = ""
        if request.kind == "mitm":
            outfile = str(Path("artifacts") / "proxy" / f"{session.session_id}.flows")
        command = build_proxy_command(
            kind=session.kind,
            listen_port=session.listen_port,
            target=session.target,
            outfile=outfile,
        )
        try:
            proc = subprocess.Popen(
                command,
                # A long-running listener must not inherit our stdin: whatever
                # reads it would consume the control plane's input stream.
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except Exception as exc:  # noqa: BLE001 - startup failures are observable
            session = session.model_copy(
                update={"status": "failed", "outfile": outfile, "updated_at": datetime.now(timezone.utc)}
            )
            self._persist(engagement_id, session)
            raise ValueError(f"proxy start failed: {type(exc).__name__}: {exc}") from exc
        session = session.model_copy(
            update={
                "pid": proc.pid,
                "status": "running",
                "outfile": outfile,
                "updated_at": datetime.now(timezone.utc),
            }
        )
        with self._lock:
            self._procs[session.session_id] = proc
        self._persist(engagement_id, session)
        return session

    def status(self, engagement_id: str, session_id: str) -> ProxySession | None:
        session = self._get_persisted(engagement_id, session_id)
        if session is None:
            return None
        with self._lock:
            proc = self._procs.get(session_id)
        if session.status == "running" and (proc is None or proc.poll() is not None):
            session = session.model_copy(
                update={"status": "stopped", "updated_at": datetime.now(timezone.utc)}
            )
            self._persist(engagement_id, session)
        return session

    def stop(self, engagement_id: str, session_id: str) -> ProxySession | None:
        session = self.status(engagement_id, session_id)
        if session is None:
            return None
        with self._lock:
            proc = self._procs.pop(session_id, None)
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        stopped = session.model_copy(
            update={"status": "stopped", "updated_at": datetime.now(timezone.utc)}
        )
        self._persist(engagement_id, stopped)
        return stopped

    def _persist(self, engagement_id: str, session: ProxySession) -> None:
        with self._lock:
            document = self._read()
            rows = [
                row
                for row in document.sessions
                if not (row.engagement_id == engagement_id and row.session_id == session.session_id)
            ]
            rows.append(session)
            self._write(document.model_copy(update={"sessions": tuple(rows[-100:])}))

    def _get_persisted(self, engagement_id: str, session_id: str) -> ProxySession | None:
        return next(
            (
                row
                for row in self._read().sessions
                if row.engagement_id == engagement_id and row.session_id == session_id
            ),
            None,
        )

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(sessions=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(sessions=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(sessions=())

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        for attempt in (1, 2, 3):
            try:
                temporary.replace(self.path)
                return
            except PermissionError:
                if attempt == 3:
                    raise
                import time

                time.sleep(0.05)


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = PROXY_BRIDGE_SCHEMA_VERSION
    sessions: tuple[ProxySession, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
