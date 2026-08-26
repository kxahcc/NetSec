from __future__ import annotations

from agent.core.common import compact_plain_lines
from dataclasses import asdict, dataclass
import os
import queue
import re
import shlex
import shutil
import signal
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any


@dataclass
class KaliBashResult:
    status: str
    returncode: int | None
    stdout: str
    stderr: str
    session: dict[str, Any]
    job: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        if self.job is None:
            payload["job"] = {}
        return payload


class KaliBashManager:
    """Small persistent shell manager for Kali-side operator work.

    The manager is intentionally process-local. SessionStore persists metadata
    and job PIDs for audit/resume; a newly resumed Python process can inspect or
    kill persisted jobs, while active foreground shell state is recreated on
    demand.
    """

    def __init__(self) -> None:
        self._sessions: dict[str, _BashSession] = {}
        self._lock = threading.RLock()

    def exec(
        self,
        *,
        session_id: str,
        command: str,
        cwd: str | None,
        env: dict[str, str] | None,
        stdin: str | None,
        timeout_seconds: int,
        background: bool,
        log_dir: Path,
        max_output_chars: int = 12000,
    ) -> KaliBashResult:
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None or not session.is_alive():
                session = _BashSession(session_id=session_id, cwd=cwd, env=env)
                self._sessions[session_id] = session
            elif cwd:
                session.set_cwd(cwd)
            if env:
                session.update_env(env)
        return session.exec(
            command=command,
            stdin=stdin,
            timeout_seconds=timeout_seconds,
            background=background,
            log_dir=log_dir,
            max_output_chars=max_output_chars,
        )

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "sessions": {
                    session_id: session.snapshot()
                    for session_id, session in sorted(self._sessions.items())
                }
            }


class _BashSession:
    def __init__(self, *, session_id: str, cwd: str | None, env: dict[str, str] | None) -> None:
        self.session_id = session_id
        self.cwd = str(Path(cwd).resolve()) if cwd else str(Path.cwd().resolve())
        self.env = {str(key): str(value) for key, value in (env or {}).items()}
        self.shell = _select_shell()
        self.created_at = time.time()
        self.last_command = ""
        self.stdout_queue: queue.Queue[str] = queue.Queue()
        self.stderr_queue: queue.Queue[str] = queue.Queue()
        process_env = os.environ.copy()
        process_env.update(
            {
                "GIT_TERMINAL_PROMPT": "0",
                "PIP_NO_INPUT": "1",
                "DEBIAN_FRONTEND": "noninteractive",
                "PYTHONUNBUFFERED": "1",
            }
        )
        process_env.update(self.env)
        self.process = subprocess.Popen(
            self.shell,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.cwd,
            env=process_env,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            start_new_session=True,
        )
        if self.process.stdout is not None:
            threading.Thread(target=_drain_pipe, args=(self.process.stdout, self.stdout_queue), daemon=True).start()
        if self.process.stderr is not None:
            threading.Thread(target=_drain_pipe, args=(self.process.stderr, self.stderr_queue), daemon=True).start()
        time.sleep(0.05)
        self._drain_queues()

    def is_alive(self) -> bool:
        return self.process.poll() is None

    def set_cwd(self, cwd: str) -> None:
        resolved = str(Path(cwd).resolve())
        self._write(f"cd {shlex.quote(resolved)}\n")
        self.cwd = resolved

    def update_env(self, env: dict[str, str]) -> None:
        for key, value in env.items():
            safe_key = re.sub(r"[^A-Za-z0-9_]", "_", str(key))
            if not safe_key:
                continue
            self._write(f"export {safe_key}={shlex.quote(str(value))}\n")
            self.env[safe_key] = str(value)

    def exec(
        self,
        *,
        command: str,
        stdin: str | None,
        timeout_seconds: int,
        background: bool,
        log_dir: Path,
        max_output_chars: int,
    ) -> KaliBashResult:
        if not self.is_alive():
            return KaliBashResult(
                status="failed",
                returncode=1,
                stdout="",
                stderr="Kali bash session is not alive.",
                session=self.snapshot(),
            )
        self.last_command = command
        self._drain_queues()
        marker = f"__NETSEC_BASH_{int(time.time() * 1000)}_{os.getpid()}__"
        log_dir = log_dir.resolve()
        if background:
            log_dir.mkdir(parents=True, exist_ok=True)
            job_id = f"{self.session_id}-{int(time.time() * 1000)}"
            log_path = (log_dir / f"{job_id}.log").resolve()
            script_path = _write_script(log_dir, command=command, stdin=stdin)
            shell_command = (
                f"{_background_launch_command(script_path, log_path)} "
                f"printf '\\n{marker}:BG:%s:%s:%s\\n' \"$!\" \"$PWD\" {shlex.quote(str(log_path))}\n"
            )
        else:
            log_dir.mkdir(parents=True, exist_ok=True)
            script_path = _write_script(log_dir, command=command, stdin=stdin)
            shell_command = f"{shlex.quote(_script_shell_binary())} {shlex.quote(str(script_path))}\nprintf '\\n{marker}:DONE:%s:%s\\n' \"$?\" \"$PWD\"\n"
        self._write(shell_command)
        stdout, stderr, marker_line, timed_out = self._collect_until_marker(marker, timeout_seconds=timeout_seconds)
        stdout = _clip(_remove_marker_line(stdout, marker), max_output_chars)
        stderr = _clip(stderr, max_output_chars)
        if timed_out:
            self.terminate()
            return KaliBashResult(
                status="timeout",
                returncode=None,
                stdout=stdout,
                stderr=(stderr + "\n" if stderr else "") + f"Timed out after {timeout_seconds}s; foreground shell session was reset.",
                session=self.snapshot(),
            )
        if background:
            job = _parse_background_marker(marker_line)
            if job is not None:
                job["job_id"] = job_id
                job["session_id"] = self.session_id
            return KaliBashResult(
                status="success" if job else "failed",
                returncode=0 if job else 1,
                stdout=stdout,
                stderr=stderr,
                session=self.snapshot(),
                job=job,
            )
        returncode, cwd = _parse_done_marker(marker_line)
        if cwd:
            self.cwd = cwd
        return KaliBashResult(
            status="success" if returncode == 0 else "failed",
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            session=self.snapshot(),
        )

    def snapshot(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "pid": self.process.pid,
            "alive": self.is_alive(),
            "cwd": self.cwd,
            "shell": list(self.shell),
            "created_at_epoch": self.created_at,
            "last_command": self.last_command[:500],
        }

    def terminate(self) -> None:
        if self.process.poll() is not None:
            return
        try:
            os.killpg(self.process.pid, signal.SIGTERM)
        except Exception:
            try:
                self.process.terminate()
            except Exception:  # noqa: BLE001 - process already gone; shutdown is best-effort.
                return
        try:
            self.process.wait(timeout=1)
        except Exception:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except Exception:
                try:
                    self.process.kill()
                except Exception:  # noqa: BLE001 - process already gone; shutdown is best-effort.
                    return

    def _write(self, text: str) -> None:
        if self.process.stdin is None:
            raise RuntimeError("Kali bash session stdin is closed.")
        self.process.stdin.write(text)
        self.process.stdin.flush()

    def _collect_until_marker(self, marker: str, *, timeout_seconds: int) -> tuple[str, str, str, bool]:
        deadline = time.time() + max(1, timeout_seconds)
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        marker_line = ""
        while time.time() < deadline:
            stdout_parts.extend(_queue_get_all(self.stdout_queue))
            stderr_parts.extend(_queue_get_all(self.stderr_queue))
            combined_stdout = "".join(stdout_parts)
            for line in combined_stdout.splitlines():
                if marker in line:
                    marker_line = line.strip()
                    return combined_stdout, "".join(stderr_parts), marker_line, False
            if self.process.poll() is not None:
                break
            time.sleep(0.03)
        stdout_parts.extend(_queue_get_all(self.stdout_queue))
        stderr_parts.extend(_queue_get_all(self.stderr_queue))
        return "".join(stdout_parts), "".join(stderr_parts), marker_line, True

    def _drain_queues(self) -> None:
        _queue_get_all(self.stdout_queue)
        _queue_get_all(self.stderr_queue)


def bash_manager() -> KaliBashManager:
    return _MANAGER


def check_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def terminate_pid(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, signal.SIGTERM)
        return True
    except OSError:
        return False


def _select_shell() -> list[str]:
    bash = shutil.which("bash")
    if bash:
        return [bash, "--noprofile", "--norc"]
    sh = shutil.which("sh") or "/bin/sh"
    return [sh]


def _with_stdin(command: str, stdin: str | None) -> str:
    if not stdin:
        return command
    marker = f"__NETSEC_STDIN_{int(time.time() * 1000)}__"
    return f"{command} <<'{marker}'\n{stdin}\n{marker}"


def _write_script(log_dir: Path, *, command: str, stdin: str | None) -> Path:
    resolved_dir = log_dir.resolve()
    resolved_dir.mkdir(parents=True, exist_ok=True)
    path = (resolved_dir / f"cmd-{uuid.uuid4().hex}.sh").resolve()
    path.write_text("#!/usr/bin/env bash\nset +e\n" + _with_stdin(command, stdin) + "\n", encoding="utf-8")
    try:
        path.chmod(0o700)
    except OSError:
        pass
    return path


def _script_shell_binary() -> str:
    return shutil.which("bash") or shutil.which("sh") or "/bin/sh"


def _background_launch_command(script_path: Path, log_path: Path) -> str:
    shell = shlex.quote(_script_shell_binary())
    script = shlex.quote(str(script_path))
    log = shlex.quote(str(log_path))
    if shutil.which("setsid"):
        launcher = shlex.quote(shutil.which("setsid") or "setsid")
        return f"{launcher} {shell} {script} > {log} 2>&1 < /dev/null &"
    if shutil.which("nohup"):
        launcher = shlex.quote(shutil.which("nohup") or "nohup")
        return f"{launcher} {shell} {script} > {log} 2>&1 < /dev/null &"
    return f"{shell} {script} > {log} 2>&1 < /dev/null &"


def _drain_pipe(pipe: Any, output: queue.Queue[str]) -> None:
    try:
        for line in pipe:
            output.put(str(line))
    except Exception:  # noqa: BLE001 - pipe closed; drain thread exits silently.
        return


def _queue_get_all(items: queue.Queue[str]) -> list[str]:
    rows: list[str] = []
    while True:
        try:
            rows.append(items.get_nowait())
        except queue.Empty:
            return rows


def _remove_marker_line(text: str, marker: str) -> str:
    return "\n".join(line for line in text.splitlines() if marker not in line)


def _parse_done_marker(line: str) -> tuple[int | None, str]:
    match = re.search(r"__NETSEC_BASH_[^:]+:DONE:(?P<code>\d+):(?P<cwd>.+)$", line)
    if not match:
        return None, ""
    return int(match.group("code")), match.group("cwd").strip()


def _parse_background_marker(line: str) -> dict[str, Any] | None:
    match = re.search(r"__NETSEC_BASH_[^:]+:BG:(?P<pid>\d+):(?P<cwd>.*):(?P<log>.+)$", line)
    if not match:
        return None
    pid = int(match.group("pid"))
    return {
        "pid": pid,
        "cwd": match.group("cwd").strip(),
        "log_path": match.group("log").strip(),
        "alive": check_pid_alive(pid),
    }


def _clip(text: str, max_chars: int) -> str:
    return compact_plain_lines(text, limit=max_chars)


_MANAGER = KaliBashManager()
