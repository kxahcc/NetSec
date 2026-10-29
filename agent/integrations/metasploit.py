from __future__ import annotations

from dataclasses import asdict, dataclass
import os
import re
import time
from typing import Any
import json

import httpx

from .cancellable_http import CancellableHTTPCancelled, cancellable_http_request


try:  # Metasploit's msgrpc API uses MessagePack.
    import msgpack  # type: ignore
except ImportError:  # pragma: no cover - exercised through availability checks.
    msgpack = None  # type: ignore


TRUE_VALUES = {"1", "true", "yes", "on", "rpc"}
SECRET_KEYS = {"pass", "password", "smbpass", "db_password", "token", "api_key", "secret"}


class MetasploitRPCError(RuntimeError):
    pass


class MetasploitRPCUnavailable(MetasploitRPCError):
    pass


class MetasploitRPCCancelled(MetasploitRPCError):
    pass


@dataclass(frozen=True)
class MetasploitRPCConfig:
    host: str = "127.0.0.1"
    port: int = 55552
    ssl: bool = False
    uri: str = "/api/"
    username: str = "msf"
    password: str = ""
    workspace: str = "netsec-agent"
    timeout_seconds: int = 120

    @classmethod
    def from_env(cls, *, timeout_seconds: int = 120) -> "MetasploitRPCConfig":
        configured_timeout = os.environ.get("MSF_RPC_TIMEOUT")
        if configured_timeout:
            try:
                timeout_seconds = int(configured_timeout)
            except (TypeError, ValueError):
                pass
        return cls(
            host=os.environ.get("MSF_RPC_HOST", "127.0.0.1"),
            port=int(os.environ.get("MSF_RPC_PORT", "55552")),
            ssl=_truthy(os.environ.get("MSF_RPC_SSL", "")),
            uri=os.environ.get("MSF_RPC_URI", "/api/"),
            username=os.environ.get("MSF_RPC_USER", "msf"),
            password=os.environ.get("MSF_RPC_PASS", ""),
            workspace=os.environ.get("MSF_WORKSPACE", "netsec-agent"),
            timeout_seconds=timeout_seconds,
        )

    @property
    def url(self) -> str:
        scheme = "https" if self.ssl else "http"
        uri = self.uri if self.uri.startswith("/") else f"/{self.uri}"
        return f"{scheme}://{self.host}:{self.port}{uri}"

    def sanitized(self) -> dict[str, Any]:
        data = asdict(self)
        data["password"] = "***" if self.password else ""
        data["url"] = self.url
        return data


@dataclass(frozen=True)
class MetasploitRPCResult:
    status: str
    stdout: str
    stderr: str
    returncode: int
    command_script: str
    rpc_state: dict[str, Any]


class MetasploitRPCClient:
    def __init__(self, config: MetasploitRPCConfig, *, cancellation: Any | None = None) -> None:
        self.config = config
        self.cancellation = cancellation
        self._token: str | None = None

    def login(self) -> str:
        if msgpack is None:
            raise MetasploitRPCUnavailable("Python package 'msgpack' is required for Metasploit RPC.")
        if not self.config.password:
            raise MetasploitRPCUnavailable("MSF_RPC_PASS is not set.")
        payload = self._post(["auth.login", self.config.username, self.config.password])
        if payload.get("result") != "success" or not payload.get("token"):
            raise MetasploitRPCError(f"Metasploit RPC login failed: {payload}")
        self._token = str(payload["token"])
        return self._token

    def call(self, method: str, *params: Any) -> dict[str, Any]:
        token = self._token or self.login()
        return self._post([method, token, *params])

    def run_console_script(self, script: str, *, timeout_seconds: int | None = None) -> MetasploitRPCResult:
        timeout = timeout_seconds or self.config.timeout_seconds
        commands = normalize_console_script(script, workspace=self.config.workspace)
        console_id = ""
        stdout_parts: list[str] = []
        stderr = ""
        sessions: dict[str, Any] = {}
        modules: dict[str, Any] = {}
        created: dict[str, Any] = {}
        try:
            created = self.call("console.create")
            console_id = str(created.get("id") or "")
            if not console_id:
                raise MetasploitRPCError(f"console.create returned no console id: {created}")
            self.call("console.write", console_id, commands)
            deadline = time.time() + max(1, timeout)
            quiet_reads = 0
            while time.time() < deadline:
                chunk = self.call("console.read", console_id)
                data = _decode_rpc_text(chunk.get("data", ""))
                if data:
                    stdout_parts.append(data)
                    quiet_reads = 0
                else:
                    quiet_reads += 1
                busy = bool(chunk.get("busy", False))
                if not busy and stdout_parts and quiet_reads >= 1:
                    break
                time.sleep(0.5)
            else:
                stderr = f"Metasploit RPC console timed out after {timeout}s"
            try:
                sessions = self.call("session.list")
            except MetasploitRPCError as exc:
                sessions = {"error": str(exc)}
            try:
                modules = self.call("module.stats")
            except MetasploitRPCError as exc:
                modules = {"error": str(exc)}
        except MetasploitRPCError as exc:
            stderr = str(exc)
        finally:
            if console_id:
                try:
                    self.call("console.destroy", console_id)
                except MetasploitRPCError:
                    pass

        stdout = "".join(stdout_parts)
        status = "success" if not stderr else "failed"
        return MetasploitRPCResult(
            status=status,
            stdout=stdout,
            stderr=stderr,
            returncode=0 if status == "success" else 1,
            command_script=commands,
            rpc_state={
                "adapter": "rpc",
                "workspace": self.config.workspace,
                "rpc": self.config.sanitized(),
                "console": {"created": created, "destroyed": bool(console_id)},
                "sessions": sessions,
                "module_stats": modules,
            },
        )

    def read_workspace_state(self) -> MetasploitRPCResult:
        """Read workspace/session state through RPC APIs without console table rendering."""

        self.login()
        errors: dict[str, str] = {}

        def safe_call(method: str, *params: Any) -> Any:
            try:
                return self.call(method, *params)
            except MetasploitRPCError as exc:
                key = method if not params else f"{method}({','.join(type(item).__name__ for item in params)})"
                errors[key] = str(exc)
                return {}

        sessions = safe_call("session.list")
        jobs = safe_call("job.list")
        module_stats = safe_call("module.stats")
        hosts = self._db_collection("db.hosts", errors)
        services = self._db_collection("db.services", errors)
        vulns = self._db_collection("db.vulns", errors)

        payload = {
            "type": "metasploit_workspace_state",
            "workspace": self.config.workspace,
            "counts": {
                "hosts": _count_rpc_collection(hosts),
                "services": _count_rpc_collection(services),
                "vulns": _count_rpc_collection(vulns),
                "sessions": _count_rpc_collection(sessions),
                "jobs": _count_rpc_collection(jobs),
            },
            "sessions": sessions,
            "jobs": jobs,
            "module_stats": module_stats,
            "db": {
                "hosts": hosts,
                "services": services,
                "vulns": vulns,
            },
            "errors": errors,
        }
        stdout = json.dumps(payload, ensure_ascii=False, indent=2)
        return MetasploitRPCResult(
            status="success",
            stdout=stdout,
            stderr="",
            returncode=0,
            command_script="rpc.workspace_state",
            rpc_state={
                "adapter": "rpc",
                "workspace": self.config.workspace,
                "rpc": self.config.sanitized(),
                "sessions": sessions,
                "jobs": jobs,
                "module_stats": module_stats,
                "db": payload["db"],
                "errors": errors,
            },
        )

    def search_modules(self, query: str, *, max_results: int = 20) -> MetasploitRPCResult:
        """Search Metasploit modules through RPC instead of console rendering."""

        self.login()
        errors: dict[str, str] = {}
        payload: Any = {}
        attempts: list[tuple[Any, ...]] = [
            (query,),
            (query, {}),
            ({"query": query},),
        ]
        for params in attempts:
            try:
                payload = self.call("module.search", *params)
                break
            except MetasploitRPCError as exc:
                errors[f"module.search({len(params)})"] = str(exc)
                payload = {}

        modules = _normalize_module_search_results(payload)
        if max_results > 0:
            modules = modules[:max_results]
        stdout_payload = {
            "type": "metasploit_module_search",
            "query": query,
            "count": len(modules),
            "modules": modules,
            "errors": errors,
        }
        status = "success" if modules or not errors else "failed"
        stdout = json.dumps(stdout_payload, ensure_ascii=False, indent=2)
        stderr = "" if status == "success" else "; ".join(errors.values())
        return MetasploitRPCResult(
            status=status,
            stdout=stdout,
            stderr=stderr,
            returncode=0 if status == "success" else 1,
            command_script=f"rpc.module.search {query}",
            rpc_state={
                "adapter": "rpc",
                "workspace": self.config.workspace,
                "rpc": self.config.sanitized(),
                "module_search": stdout_payload,
                "errors": errors,
            },
        )

    def module_info(self, module: str) -> MetasploitRPCResult:
        """Read Metasploit module metadata/options through native RPC calls."""

        self.login()
        module_type, module_name = _split_module_ref(module)
        errors: dict[str, str] = {}

        def safe_call(method: str, *params: Any) -> Any:
            try:
                return self.call(method, *params)
            except MetasploitRPCError as exc:
                errors[f"{method}({len(params)})"] = str(exc)
                return {}

        info = safe_call("module.info", module_type, module_name)
        options = safe_call("module.options", module_type, module_name)
        targets: Any = []
        for target_id in range(0, 5):
            targets = safe_call("module.target_compatible_payloads", module_name, target_id)
            if isinstance(targets, list) and targets:
                break
        payload = {
            "type": "metasploit_module_info",
            "module": module,
            "module_type": module_type,
            "module_name": module_name,
            "info": info if isinstance(info, dict) else {},
            "options": options if isinstance(options, dict) else {},
            "target_compatible_payloads": targets,
            "errors": errors,
        }
        stdout = json.dumps(payload, ensure_ascii=False, indent=2)
        status = "success" if payload["info"] or payload["options"] else "failed"
        stderr = "" if status == "success" else "; ".join(errors.values())
        return MetasploitRPCResult(
            status=status,
            stdout=stdout,
            stderr=stderr,
            returncode=0 if status == "success" else 1,
            command_script=f"rpc.module.info {module}",
            rpc_state={
                "adapter": "rpc",
                "workspace": self.config.workspace,
                "rpc": self.config.sanitized(),
                "module_info": payload,
                "errors": errors,
            },
        )

    def _db_collection(self, method: str, errors: dict[str, str]) -> Any:
        """Call Metasploit DB collection methods across msgrpc variants.

        Some Kali/Metasploit builds accept no args, some accept a workspace
        string, and some accept an options mapping. Workspace state should be
        best-effort metadata, not a reason to fail the whole Agent run.
        """

        attempts: list[tuple[str, tuple[Any, ...]]] = [
            ("workspace_options", ({"workspace": self.config.workspace},)),
            ("workspace_name", (self.config.workspace,)),
            ("empty_options", ({},)),
            ("no_args", ()),
        ]
        for label, params in attempts:
            try:
                payload = self.call(method, *params)
            except MetasploitRPCError as exc:
                errors[f"{method}:{label}"] = str(exc)
                continue
            if _rpc_collection_has_error(payload):
                errors[f"{method}:{label}"] = str(payload)
                continue
            _clear_method_errors(errors, method)
            return payload
        return {}

    def _post(self, values: list[Any]) -> dict[str, Any]:
        if msgpack is None:
            raise MetasploitRPCUnavailable("Python package 'msgpack' is required for Metasploit RPC.")
        try:
            response = cancellable_http_request(
                method="POST",
                url=self.config.url,
                headers={"Content-Type": "binary/message-pack", "Accept": "binary/message-pack"},
                content=msgpack.packb(values, use_bin_type=True),
                timeout_seconds=self.config.timeout_seconds,
                cancellation=self.cancellation,
            )
        except CancellableHTTPCancelled as exc:
            raise MetasploitRPCCancelled(str(exc)) from exc
        except httpx.TimeoutException as exc:
            raise MetasploitRPCUnavailable(
                f"Metasploit RPC timed out after {self.config.timeout_seconds}s"
            ) from exc
        except httpx.HTTPError as exc:
            raise MetasploitRPCUnavailable(f"Cannot reach Metasploit RPC at {self.config.url}: {exc}") from exc
        return normalize_rpc_payload(msgpack.unpackb(response.content, raw=False, strict_map_key=False))


def should_use_rpc(arguments: dict[str, Any]) -> bool:
    adapter = str(arguments.get("adapter") or os.environ.get("NETSEC_MSF_ADAPTER", "")).strip().lower()
    if adapter:
        return adapter == "rpc"
    # Prefer RPC by default for Agent-driven non-interactive runs. The
    # msfconsole console adapter frequently needs /dev/tty on Kali and pollutes
    # parser/context with banner and terminal errors. Operators can still force
    # console with NETSEC_MSF_ADAPTER=console.
    return True


def normalize_console_script(script: str, *, workspace: str = "") -> str:
    commands = []
    for part in script.replace("\r\n", "\n").replace("\r", "\n").splitlines():
        command = _strip_trailing_console_exit(part.strip())
        if not command or command.lower() in {"exit", "exit -y", "quit"}:
            continue
        commands.append(command)
    if workspace:
        commands = [f"workspace -a {workspace}", f"workspace {workspace}", *commands]
    return "\n".join(commands) + "\n"


def _strip_trailing_console_exit(command: str) -> str:
    text = str(command or "").strip()
    lowered = text.lower()
    for suffix in ("; exit -y", "; exit", "; quit"):
        if lowered.endswith(suffix):
            return text[: -len(suffix)].rstrip()
    return text


def redact_metasploit_script(script: str) -> str:
    redacted = []
    for raw_line in script.splitlines():
        line = raw_line
        for key in SECRET_KEYS:
            line = _redact_msf_set_value(line, key)
        redacted.append(line)
    return "\n".join(redacted)


def _redact_msf_set_value(line: str, key: str) -> str:
    pattern = re.compile(
        rf"(?i)(?P<prefix>(?:^|;\s*)set\s+{re.escape(key)}\s+)(?P<value>\"[^\"]*\"|'[^']*'|[^;\s]+)"
    )
    return pattern.sub(lambda match: f"{match.group('prefix')}***", line)


def clean_metasploit_output(text: str) -> str:
    """Strip framework banners/noise while preserving module and check evidence."""

    raw_text = str(text or "")
    stripped_text = raw_text.lstrip()
    if stripped_text.startswith(("{", "[")):
        return raw_text.strip()

    cleaned: list[str] = []
    skip_ascii_art = False
    for raw_line in raw_text.splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            if cleaned and cleaned[-1] != "":
                cleaned.append("")
            continue
        lower = stripped.lower()
        if lower.startswith("=[ metasploit") or lower.startswith("+ -- --=["):
            skip_ascii_art = False
            continue
        if _looks_like_msf_banner_noise(stripped):
            skip_ascii_art = True
            continue
        if "metasploit documentation:" in lower or "rapid7 open source project" in lower:
            continue
        if lower.startswith("[-] database not connected"):
            continue
        if lower in {"[*] server started.", "[*] server started"}:
            cleaned.append("[*] Metasploit local handler/server started (tool lifecycle; not target evidence by itself).")
            continue
        if lower in {"[*] server stopped.", "[*] server stopped"}:
            cleaned.append("[*] Metasploit local handler/server stopped (tool lifecycle; not target impact evidence by itself).")
            continue
        if set(stripped) <= {"_", "-", "=", "%", "[", "]", "|", " ", "$", "`", "'", ".", ",", ";", ":", "\\", "/", "&"}:
            skip_ascii_art = True
            continue
        if skip_ascii_art and not _looks_like_msf_signal(stripped):
            continue
        skip_ascii_art = False
        cleaned.append(line)
    while cleaned and cleaned[-1] == "":
        cleaned.pop()
    return "\n".join(cleaned)


def extract_msfconsole_script(command: list[str]) -> str:
    try:
        index = command.index("-x")
    except ValueError as exc:
        raise MetasploitRPCError("msfconsole command plan has no -x script to replay through RPC.") from exc
    try:
        return str(command[index + 1])
    except IndexError as exc:
        raise MetasploitRPCError("msfconsole command plan has an empty -x script.") from exc


def normalize_rpc_payload(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, dict):
        return {str(normalize_rpc_payload(key)): normalize_rpc_payload(item) for key, item in value.items()}
    if isinstance(value, list):
        return [normalize_rpc_payload(item) for item in value]
    if isinstance(value, tuple):
        return tuple(normalize_rpc_payload(item) for item in value)
    return value


def _truthy(value: str | None) -> bool:
    return str(value or "").strip().lower() in TRUE_VALUES


def _decode_rpc_text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value or "")


def _count_rpc_collection(value: Any) -> int:
    if isinstance(value, dict):
        if "error" in value and len(value) == 1:
            return 0
        return len(value)
    if isinstance(value, (list, tuple, set)):
        return len(value)
    return 0


def _normalize_module_search_results(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict):
        for key in ("modules", "results", "matches"):
            value = payload.get(key)
            if isinstance(value, list):
                return [_normalize_module_row(item) for item in value if isinstance(item, dict)]
        if all(isinstance(value, dict) for value in payload.values()):
            return [_normalize_module_row(value) for value in payload.values()]
    if isinstance(payload, list):
        return [_normalize_module_row(item) for item in payload if isinstance(item, dict)]
    return []


def _normalize_module_row(item: dict[str, Any]) -> dict[str, Any]:
    name = str(item.get("fullname") or item.get("name") or item.get("refname") or item.get("module") or "")
    rank = str(item.get("rank") or item.get("rank_string") or "")
    disclosure = str(item.get("disclosure_date") or item.get("date") or "")
    description = str(item.get("description") or item.get("desc") or "")
    row = {
        "name": name,
        "rank": rank,
        "disclosure_date": disclosure,
        "description": description[:500],
    }
    for key in ("type", "platform", "arch", "references", "check"):
        if key in item:
            row[key] = item[key]
    return row


def _split_module_ref(module: str) -> tuple[str, str]:
    text = str(module or "").strip()
    if "/" not in text:
        return "exploit", text
    module_type, rest = text.split("/", 1)
    if module_type not in {"exploit", "auxiliary", "post", "payload", "encoder", "nop", "evasion"}:
        return "exploit", text
    return module_type, rest


def _rpc_collection_has_error(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    if "error" in value:
        return True
    result = str(value.get("result") or "").strip().lower()
    return result in {"failure", "error"} or "error_message" in value


def _clear_method_errors(errors: dict[str, str], method: str) -> None:
    for key in list(errors):
        if key == method or key.startswith(f"{method}:") or key.startswith(f"{method}("):
            errors.pop(key, None)


def _looks_like_msf_signal(line: str) -> bool:
    lowered = line.lower()
    prefixes = (
        "name:",
        "module:",
        "rank:",
        "platform:",
        "arch:",
        "privileged:",
        "license:",
        "disclosed:",
        "check supported:",
        "basic options:",
        "payload information:",
        "description:",
        "references:",
        "matching modules",
        "#  name",
        "exploit/",
        "auxiliary/",
        "post/",
        "payload/",
        "[*]",
        "[+]",
        "[-]",
    )
    return lowered.startswith(prefixes) or "cve-" in lowered


def _looks_like_msf_banner_noise(line: str) -> bool:
    lowered = line.lower()
    if line.lstrip().startswith(("{", "[")):
        return False
    banner_fragments = (
        "i love shells",
        "wake up, neo",
        "the matrix has you",
        "follow the white rabbit",
        "kernel null pointer dereference",
        "d34db33f",
        "egypt",
    )
    if any(fragment in lowered for fragment in banner_fragments):
        return True
    if "dtb.dtb" in lowered or "yvP".lower() in lowered:
        return True
    if "cowsay" in lowered or "toilet" in lowered or "figlet" in lowered:
        return True
    if "metasploit" in lowered and not _looks_like_msf_signal(line):
        return True
    compact = line.replace(" ", "")
    if len(compact) >= 24:
        letters = sum(ch.isalpha() for ch in compact)
        repeated_runs = any(ch * 8 in compact for ch in "MmNnWw_-=*#")
        if repeated_runs and letters / max(len(compact), 1) > 0.6:
            return True
    return False
