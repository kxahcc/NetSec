from __future__ import annotations

import json
import sys
import inspect
from dataclasses import dataclass
from http.cookies import SimpleCookie
from pathlib import Path
from threading import RLock
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
    ExternalCliToolSpec,
    RESIDENT_BASE_CAPABILITY_IDS,
    TaskSpec,
)

from agent.tools.base_tools import browser_base_capabilities, python_base_capability
from agent.runtime.text_safety import readable_excerpt
from agent.runtime.session_scope import session_scope_id
from agent.tools.capability_packs import CapabilityPack, CapabilityPackRegistry
from agent.tools.capability_pack_plugins import (
    load_installed_capability_packs,
    plugin_context,
)
from agent.tools.capability_outputs import apply_capability_output_kinds
from agent.tools.capability_pack_support import workspace_path
from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.advanced_security_packs import build_advanced_security_packs
from agent.tools.adversarial_live_pack import build_adversarial_live_pack
from agent.tools.ad_ldif_pack import build_ad_ldif_pack
from agent.tools.api_transport_pack import build_api_transport_pack
from agent.tools.api_graphql_pack import build_api_graphql_pack
from agent.tools.binary_format_pack import build_binary_format_pack
from agent.tools.cloud_iac_pack import build_cloud_iac_pack
from agent.tools.container_config_pack import build_container_config_pack
from agent.tools.crypto_rsa_pack import build_crypto_rsa_pack
from agent.tools.crypto_analysis_pack import build_crypto_analysis_packs
from agent.tools.dependency_lock_pack import build_dependency_lock_pack
from agent.tools.mobile_apk_pack import build_mobile_apk_pack
from agent.tools.forensics_disk_pack import build_forensics_disk_pack
from agent.tools.browser_forensics_pack import build_browser_forensics_pack
from agent.tools.host_baseline_pack import build_host_baseline_pack
from agent.tools.host_ad_protocol_pack import build_host_ad_protocol_pack
from agent.tools.api_contract_pack import build_api_contract_pack
from agent.tools.pwn_core_pack import build_pwn_core_pack
from agent.tools.nmap_results_pack import build_nmap_results_pack
from agent.tools.osint_registry_pack import build_osint_registry_pack
from agent.tools.recon_intel_pack import build_recon_intel_packs
from agent.tools.sarif_osv_pack import build_sarif_osv_pack
from agent.tools.forensics_export_pack import build_forensics_export_pack
from agent.tools.junit_evidence_pack import build_junit_evidence_pack
from agent.tools.domain_primitives import (
    archive_list,
    binary_inspect,
    binary_strings,
    crypto_number_theory,
    crypto_transform,
    ctf_flag_scan,
    forensics_inspect,
)
from agent.tools.external_domain_tools import build_external_domain_handlers
from agent.tools.external_cli_pack import build_external_cli_packs
from agent.tools.extended_security_packs import build_extended_security_packs
from agent.kernel.errors import ToolTimeoutError
from agent.providers.providers import (
    BrowserAdapter,
    HttpAdapter,
    LocalProcessRunner,
    PersistentShellSession,
)
from agent.tools.source_graph_pack import build_source_graph_pack
from agent.tools.sqlite_forensics_pack import build_sqlite_forensics_pack
from agent.tools.repair_project_pack import build_repair_project_pack
from agent.tools.network_tunnel_pack import build_network_tunnel_pack
from agent.tools.reverse_depth_pack import build_reverse_depth_pack
from agent.tools.vulnerability_active_pack import build_vulnerability_active_pack
from agent.tools.remote_python_runtime import RemotePythonRuntimeProvider
from agent.tools.workspace_git import (
    build_workspace_git_handlers,
    workspace_git_capabilities,
)
from agent.runtime.web_session import (
    build_browser_session_login_handler,
    normalize_session_identity,
    session_namespace,
)


PROCESS_READ_ONLY_BINARIES = (
    "arp-scan",
    "cat",
    "dnsx",
    "feroxbuster",
    "file",
    "fping",
    "gobuster",
    "grep",
    "head",
    "httpx",
    "jq",
    "katana",
    "masscan",
    "naabu",
    "nmap",
    "objdump",
    "readelf",
    "rg",
    "rustscan",
    "searchsploit",
    "sha1sum",
    "sha256sum",
    "strings",
    "subfinder",
    "tlsx",
    "wc",
    "wafw00f",
    "whatweb",
    "xxd",
)

PROCESS_EFFECT_POLICY = {
    "argument": "argv",
    "argument_mode": "first_token_basename",
    "default_effect": "external_side_effect",
    "rules": [
        {
            "values": [
                "arp-scan",
                "cat",
                "fping",
                "grep",
                "head",
                "jq",
                "readelf",
                "sha1sum",
                "sha256sum",
                "strings",
                "wc",
                "xxd",
            ],
            "effect_class": "read_only",
        },
        {
            "values": ["rg"],
            "effect_class": "read_only",
            "deny_tokens": ["--pre"],
        },
        {
            "values": ["file"],
            "effect_class": "read_only",
            "deny_tokens": ["-c"],
        },
        {
            "values": ["objdump"],
            "effect_class": "read_only",
            "deny_tokens": ["--plugin"],
        },
        {
            "values": ["nmap"],
            "effect_class": "read_only",
            "deny_tokens": [
                "-o",
                "--output",
                "--script",
                "-sc",
                "-ss",
                "--datadir",
                "--servicedb",
                "--versiondb",
                "--stylesheet",
                "--resume",
            ],
        },
        {
            "values": ["masscan"],
            "effect_class": "read_only",
            "deny_tokens": [
                "-o",
                "--output",
                "--resume",
                "--conf",
                "--readscan",
                "--script",
            ],
        },
        {
            "values": ["dnsx", "httpx", "naabu", "subfinder", "tlsx"],
            "effect_class": "read_only",
            "deny_tokens": [
                "-o",
                "--output",
                "-resume",
                "--resume",
                "-store-response",
                "-store-chain",
                "-srd",
                "-sr",
                "-headless",
                "-nmap",
            ],
        },
        {
            "values": ["feroxbuster", "gobuster", "katana", "whatweb", "wafw00f"],
            "effect_class": "read_only",
            "deny_tokens": [
                "-o",
                "--output",
                "--output",
                "--log",
                "--resume-from",
                "--store-response",
                "--store-chain",
                "-srd",
                "-headless",
            ],
        },
        {
            "values": ["rustscan", "searchsploit"],
            "effect_class": "read_only",
            "deny_tokens": [
                "--output",
                "-o",
                "--update",
                "-u",
                "--config",
            ],
        },
    ],
}


PROFESSIONAL_TOOL_CATALOG = (
    {"name": "nmap", "domain": "network", "usage": "service and port discovery; use nmap --help"},
    {"name": "masscan", "domain": "network", "usage": "high-speed port discovery; use masscan --help"},
    {"name": "rustscan", "domain": "network", "usage": "fast port discovery; use rustscan --help"},
    {"name": "naabu", "domain": "network", "usage": "port scanning; use naabu -h"},
    {"name": "amass", "domain": "network", "usage": "attack-surface discovery; use amass -h"},
    {"name": "subfinder", "domain": "network", "usage": "subdomain discovery; use subfinder -h"},
    {"name": "dnsx", "domain": "network", "usage": "DNS probing; use dnsx -h"},
    {"name": "httpx", "domain": "network", "usage": "HTTP probing; use httpx -h"},
    {"name": "curl", "domain": "web", "usage": "raw HTTP client; side-effecting because flags can upload or write files; prefer web.http.request for authorized HTTP reads"},
    {"name": "wget", "domain": "web", "usage": "file retrieval; side-effecting because flags can write files; prefer web.http.request for authorized HTTP reads"},
    {"name": "ffuf", "domain": "web", "usage": "content and parameter fuzzing; use ffuf -h"},
    {"name": "feroxbuster", "domain": "web", "usage": "recursive content discovery; use feroxbuster --help"},
    {"name": "gobuster", "domain": "web", "usage": "directory, DNS and vhost discovery; use gobuster help"},
    {"name": "whatweb", "domain": "web", "usage": "web technology fingerprinting; use whatweb --help"},
    {"name": "wafw00f", "domain": "web", "usage": "WAF fingerprinting; use wafw00f -h"},
    {"name": "nikto", "domain": "web", "usage": "web server checks; use nikto -Help"},
    {"name": "sqlmap", "domain": "web", "usage": "SQL-injection testing; use sqlmap -h"},
    {"name": "dalfox", "domain": "web", "usage": "XSS testing; use dalfox --help"},
    {"name": "arjun", "domain": "web", "usage": "HTTP parameter discovery; use arjun -h"},
    {"name": "katana", "domain": "web", "usage": "crawling and endpoint discovery; use katana -h"},
    {"name": "nuclei", "domain": "web", "usage": "template-based validation; use nuclei -h"},
    {"name": "openssl", "domain": "crypto", "usage": "TLS, certificates and cryptographic transforms; use openssl help"},
    {"name": "python3", "domain": "compute", "usage": "scripts, protocol clients, exploit and crypto computation"},
    {"name": "z3", "domain": "crypto", "usage": "SMT solving; use the Python z3 module or z3 --help"},
    {"name": "sage", "domain": "crypto", "usage": "advanced mathematics when installed; use sage --help"},
    {"name": "hashcat", "domain": "crypto", "usage": "offline password recovery; use hashcat --help"},
    {"name": "john", "domain": "crypto", "usage": "offline password cracking; use john --help"},
    {"name": "file", "domain": "binary", "usage": "file type identification; use file --help"},
    {"name": "strings", "domain": "binary", "usage": "extract printable strings; use strings --help"},
    {"name": "readelf", "domain": "binary", "usage": "ELF inspection; use readelf --help"},
    {"name": "objdump", "domain": "binary", "usage": "binary disassembly; use objdump --help"},
    {"name": "r2", "domain": "reverse", "usage": "radare2 binary analysis; use r2 -h"},
    {"name": "gdb", "domain": "reverse", "usage": "debugging and dynamic analysis; use gdb --help"},
    {"name": "checksec", "domain": "binary", "usage": "binary mitigation inspection; use checksec --help"},
    {"name": "ROPgadget", "domain": "reverse", "usage": "gadget discovery; use ROPgadget --help"},
    {"name": "binwalk", "domain": "forensics", "usage": "firmware and embedded-file analysis; use binwalk --help"},
    {"name": "exiftool", "domain": "forensics", "usage": "metadata inspection; use exiftool -h"},
    {"name": "tshark", "domain": "forensics", "usage": "packet capture analysis; use tshark -h"},
    {"name": "tcpdump", "domain": "forensics", "usage": "packet capture; use tcpdump --help"},
    {"name": "foremost", "domain": "forensics", "usage": "file carving; use foremost -h"},
    {"name": "nxc", "domain": "host", "usage": "SMB/LDAP/WinRM protocol checks; use nxc --help"},
    {"name": "impacket", "domain": "host", "usage": "Windows protocol tooling via installed impacket examples"},
    {"name": "smbclient", "domain": "host", "usage": "SMB access; use smbclient --help"},
    {"name": "evil-winrm", "domain": "host", "usage": "WinRM shell when authorized; use evil-winrm -h"},
    {"name": "aws", "domain": "cloud", "usage": "AWS resource and IAM inspection through the authorized account profile"},
    {"name": "az", "domain": "cloud", "usage": "Azure resource and IAM inspection through the authorized subscription profile"},
    {"name": "gcloud", "domain": "cloud", "usage": "Google Cloud resource and IAM inspection through the authorized project profile"},
    {"name": "kubectl", "domain": "cloud", "usage": "Kubernetes resource inspection through the authorized cluster context"},
    {"name": "semgrep", "domain": "whitebox", "usage": "language-aware source analysis; use semgrep --help"},
    {"name": "osv-scanner", "domain": "whitebox", "usage": "dependency vulnerability scanning; use osv-scanner --help"},
    {"name": "ghidra", "domain": "reverse", "usage": "headless reverse engineering when installed"},
    {"name": "jadx", "domain": "reverse", "usage": "APK/DEX decompilation; use jadx --help"},
    {"name": "volatility3", "domain": "forensics", "usage": "memory-image analysis when installed"},
    {"name": "sleuthkit", "domain": "forensics", "usage": "disk-image inspection through installed SleuthKit commands"},
)


OPTIONAL_RUNTIME_PACK_IDS = frozenset({"mcp", "assessment-planning"})


def _browser_handler(driver=None):
    if driver is None:
        return None
    adapter = BrowserAdapter(driver)

    def handler(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
        del provider
        result = adapter.execute(
            str(arguments.get("operation") or "navigate"),
            {
                **dict(arguments),
                "_task_id": session_namespace(
                    task,
                    arguments.get("session_identity"),
                ),
            },
        )
        return {
            "kind": "browser",
            "status": result.status,
            "target": result.target,
            "summary": result.summary,
            "artifact_refs": (result.artifact,) if result.artifact else (),
            "payload": {
                **{
                    str(key): value
                    for key, value in result.payload.items()
                    if str(key) not in {"session_id", "sessions"}
                },
                "body": result.artifact_bytes,
            },
        }

    return handler


def _file_read_handler(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
    del task, provider
    path = Path(str(arguments["path"]))
    if path.is_dir():
        return {
            "kind": "source_file",
            "status": "error",
            "target": str(path),
            "summary": (
                f"{path.name} is a directory; whitebox.file.read reads one file. "
                "Use a directory-aware capability (for example "
                "host.linux.config.inspect for host baselines) or inspect its named files."
            ),
            "payload": {"exists": True, "is_directory": True},
        }
    try:
        with path.open("rb") as handle:
            body = handle.read(32 * 1024 * 1024 + 1)
    except FileNotFoundError:
        return {
            "kind": "source_file",
            "status": "ok",
            "target": str(path),
            "summary": f"{path.name} does not exist",
            "payload": {"exists": False},
        }
    if len(body) > 32 * 1024 * 1024:
        raise CapabilityArgumentError("source file exceeds 33554432 bytes")
    return {
        "kind": "source_file",
        "status": "ok",
        "target": str(path),
        "summary": f"read {path.name}",
        "payload": {"body": body},
    }


def _process_handler(
    arguments: Mapping[str, Any],
    task: Any,
    provider: CapabilityProviderKind,
    *,
    runner=None,
    workspace: Path | None = None,
):
    del task, provider
    argv = tuple(str(item) for item in arguments.get("argv") or ())
    active_runner = runner or LocalProcessRunner(
        timeout_seconds=float(arguments.get("timeout") or 30)
    )
    cwd = arguments.get("cwd")
    if workspace is not None:
        resolved = workspace_path(workspace, cwd or ".")
        assert resolved is not None
        cwd = str(resolved)
    requested_timeout = arguments.get("timeout")
    try:
        result = _bounded_process_run(
            active_runner,
            argv,
            cwd=cwd,
            timeout_seconds=requested_timeout,
        )
    except ToolTimeoutError as exc:
        return {
            "kind": "process_error",
            "status": "error",
            "error_code": "timeout",
            "retryable": True,
            "summary": str(exc),
            "payload": {
                "stdout": exc.stdout,
                "stderr": exc.stderr,
                "timed_out": True,
                "partial_output": bool(exc.stdout or exc.stderr),
                "stdout_truncated": exc.stdout_truncated,
                "stderr_truncated": exc.stderr_truncated,
            },
        }
    summary = f"process exited {result.exit_code}"
    if result.exit_code == 127:
        command = Path(str(argv[0])).name if argv else ""
        summary = "process exited 127: command not found"
        if command:
            summary += f" ({command})"
    elif result.exit_code == 126:
        summary = "process exited 126: command is not executable"
    return {
        "kind": "process_result",
        "status": "ok" if result.exit_code == 0 else "error",
        **({"error_code": "tool_crashed"} if result.exit_code != 0 else {}),
        "summary": summary,
        "payload": {
            "stdout": result.stdout,
            "stderr": result.stderr,
            "timed_out": bool(getattr(result, "timed_out", False)),
            "stdout_truncated": bool(
                getattr(result, "stdout_truncated", False)
            ),
            "stderr_truncated": bool(
                getattr(result, "stderr_truncated", False)
            ),
        },
    }


def _bounded_process_run(
    runner: Any,
    argv: Sequence[str],
    *,
    cwd: str | None,
    timeout_seconds: Any = None,
):
    timeout: float | None = None
    if timeout_seconds is not None and not isinstance(timeout_seconds, bool):
        try:
            parsed = float(timeout_seconds)
        except (TypeError, ValueError, OverflowError):
            parsed = 0.0
        if parsed > 0:
            timeout = parsed
    kwargs: dict[str, Any] = {"cwd": cwd}
    if timeout is not None:
        try:
            parameters = inspect.signature(runner.run).parameters
        except (TypeError, ValueError):
            parameters = {}
        if "timeout_seconds" in parameters or any(
            item.kind is inspect.Parameter.VAR_KEYWORD
            for item in parameters.values()
        ):
            kwargs["timeout_seconds"] = timeout
    return runner.run(argv, **kwargs)


def _directory_handler(directory_query=None):
    if directory_query is None:
        return None

    def handler(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
        result = directory_query(dict(arguments))
        return {
            "kind": "directory_query",
            "status": "ok",
            "summary": "directory query completed",
            "payload": {"body": json.dumps(result, ensure_ascii=False).encode("utf-8")},
        }

    return handler


def _descriptor(
    capability_id: str,
    domains: tuple[str, ...],
    description: str,
    *,
    input_schema: Mapping[str, Any] | None = None,
    scope_type: str = "none",
    effect: EffectClass = EffectClass.READ_ONLY,
    risk: str = "low",
    supports_cleanup: bool | None = None,
    metadata: Mapping[str, Any] | None = None,
    provider_chain: tuple[CapabilityProviderKind, ...] | None = None,
) -> CapabilityDescriptor:
    return CapabilityDescriptor(
        capability_id=capability_id,
        domains=domains,
        description=description,
        input_schema=dict(input_schema or {}),
        scope_type=scope_type,
        effect_class=effect,
        risk=risk,
        supports_cleanup=(
            effect != EffectClass.READ_ONLY
            if supports_cleanup is None
            else bool(supports_cleanup)
        ),
        metadata=dict(metadata or {}),
        provider_chain=provider_chain
        or (
            CapabilityProviderKind.CONTAINER_PROCESS,
            CapabilityProviderKind.NATIVE_PROCESS,
            CapabilityProviderKind.PYTHON_RUNTIME,
        ),
    )


@dataclass(frozen=True)
class McpToolAdapter:
    capability_id: str
    tool_name: str
    description: str
    input_schema: Mapping[str, Any]
    invoke: Callable[[Mapping[str, Any]], Mapping[str, Any]]
    risk: str = "medium"
    scope_type: str = "none"
    effect_class: EffectClass = EffectClass.READ_ONLY
    target_argument: str = ""


class _RunnerShellSession:
    """Fallback shell for a process runner without native session support."""

    def __init__(self, runner, *, cwd: Path, timeout_seconds: float) -> None:
        self.runner = runner
        self.cwd = cwd
        self.timeout_seconds = timeout_seconds
        self.last_exit_code = 0
        self.last_output_truncated = False
        self.last_stdout_truncated = False
        self.last_stderr_truncated = False

    def run_line(self, line: str) -> str:
        result = self.runner.run(
            ["/bin/sh", "-lc", line],
            cwd=str(self.cwd),
        )
        self.last_exit_code = int(result.exit_code)
        self.last_stdout_truncated = bool(
            getattr(result, "stdout_truncated", False)
        )
        self.last_stderr_truncated = bool(
            getattr(result, "stderr_truncated", False)
        )
        self.last_output_truncated = bool(
            self.last_stdout_truncated or self.last_stderr_truncated
        )
        return "\n".join(
            item
            for item in (str(result.stdout).rstrip(), str(result.stderr).rstrip())
            if item
        )

    def close(self) -> None:
        return None


def _open_shell_session(runner, *, workspace: Path, timeout_seconds: float):
    if runner is None:
        return PersistentShellSession(
            cwd=str(workspace),
            timeout_seconds=timeout_seconds,
        ).start()
    opener = getattr(runner, "open_shell", None)
    if callable(opener):
        return opener(cwd=str(workspace), timeout_seconds=timeout_seconds)
    return _RunnerShellSession(
        runner,
        cwd=workspace,
        timeout_seconds=timeout_seconds,
    )


def _mcp_handler(tool: McpToolAdapter) -> Callable[..., Mapping[str, Any]]:
    def handler(
        arguments: Mapping[str, Any],
        task: Any,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del task, provider
        raw = dict(tool.invoke(arguments) or {})
        return {
            "kind": "mcp_tool_result",
            "status": str(raw.get("status") or "ok"),
            "summary": str(
                raw.get("summary") or raw.get("content") or ""
            ),
            "payload": dict(raw.get("payload") or raw),
        }

    return handler


def build_domain_pack_registry(
    *,
    workspace: Path,
    http_transport=None,
    browser_driver=None,
    directory_query=None,
    mcp_tools=(),
    process_runner=None,
    process_provider: CapabilityProviderKind | None = None,
    extra_packs: tuple[CapabilityPack, ...] = (),
    external_tools: Sequence[ExternalCliToolSpec] = (),
    allowed_pack_ids: tuple[str, ...] | None = None,
    skill_search_handler=None,
    dns_resolver=None,
    workspace_runtime_local: bool = True,
    remote_python_binary: str = "",
    load_capability_plugins: bool = True,
) -> CapabilityPackRegistry:
    web_http_adapter = HttpAdapter(transport=http_transport)
    browser = _browser_handler(browser_driver)
    directory = _directory_handler(directory_query)
    active_process_provider = process_provider or CapabilityProviderKind.NATIVE_PROCESS
    active_process_runner = process_runner
    if active_process_runner is None and (
        active_process_provider == CapabilityProviderKind.NATIVE_PROCESS
    ):
        active_process_runner = LocalProcessRunner()
    python_binary = (
        sys.executable
        if isinstance(active_process_runner, LocalProcessRunner)
        else "python3"
    )
    http_sessions: dict[str, dict[str, dict[str, str]]] = {}
    http_sessions_lock = RLock()

    def workspace_primitive(handler):
        def wrapped(
            arguments: Mapping[str, Any],
            task: TaskSpec,
            provider: CapabilityProviderKind,
        ):
            normalized = dict(arguments)
            if normalized.get("path"):
                resolved = workspace_path(workspace, normalized["path"])
                assert resolved is not None
                normalized["path"] = str(resolved)
            return handler(normalized, task, provider)

        return wrapped

    binary_inspect_handler = workspace_primitive(binary_inspect)
    binary_strings_handler = workspace_primitive(binary_strings)
    forensics_inspect_handler = workspace_primitive(forensics_inspect)
    archive_list_handler = workspace_primitive(archive_list)
    ctf_flag_scan_handler = workspace_primitive(ctf_flag_scan)

    def http_origin(url: str) -> str:
        parsed = urlsplit(url)
        scheme = (parsed.scheme or "http").casefold()
        default_port = 443 if scheme == "https" else 80
        return f"{scheme}://{(parsed.hostname or '').casefold()}:{parsed.port or default_port}"

    def http_session_key(task: TaskSpec, identity: Any = "") -> str:
        return f"{session_namespace(task, identity)}:http"

    def http_session_handler(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del provider
        session_identity = normalize_session_identity(
            arguments.get("session_identity")
        )
        key = http_session_key(task, session_identity)
        with http_sessions_lock:
            stored = http_sessions.get(key)
            if stored is None:
                return {
                    "kind": "http_session_error",
                    "status": "error",
                    "summary": (
                        "The task HTTP session is unavailable; recreate it before "
                        "sending requests after pause, resume or restart"
                    ),
                    "payload": {"session_missing": True},
                }
            origin = http_origin(str(arguments["url"]))
            cookies = dict(stored.get(origin) or {})
        headers = {
            str(name): str(value)
            for name, value in dict(arguments.get("headers") or {}).items()
        }
        if cookies and not any(name.casefold() == "cookie" for name in headers):
            headers["Cookie"] = "; ".join(
                f"{name}={value}" for name, value in sorted(cookies.items())
            )
        response = web_http_adapter.request(
            str(arguments.get("method") or "GET").upper(),
            str(arguments["url"]),
            headers=headers,
            body=(str(arguments["body"]).encode("utf-8") if "body" in arguments else None),
            timeout=float(arguments.get("timeout") or 30),
        )
        raw_set_cookie = next(
            (
                value
                for name, value in response.headers.items()
                if name.casefold() == "set-cookie"
            ),
            "",
        )
        for raw_cookie in raw_set_cookie.split("\n"):
            if not raw_cookie.strip():
                continue
            parsed = SimpleCookie()
            parsed.load(raw_cookie)
            for name, morsel in parsed.items():
                if str(morsel["max-age"] or "") == "0":
                    cookies.pop(name, None)
                else:
                    cookies[name] = morsel.value
        with http_sessions_lock:
            stored[origin] = cookies
            http_sessions[key] = stored
        safe_headers = {
            name: value
            for name, value in response.headers.items()
            if name.casefold() not in {"cookie", "set-cookie"}
        }
        transient = not response.ok and response.status in {
            408,
            425,
            429,
            502,
            503,
            504,
        }
        return {
            "kind": "http_response",
            "status": "ok" if response.ok else "error",
            "retryable": transient,
            "target": str(arguments["url"]),
            "summary": f"HTTP {response.status}",
            "payload": {
                "status": response.status,
                "headers": safe_headers,
                "body": response.body,
                "body_truncated": response.body_truncated,
                "url": response.url,
                "origin": origin,
                "cookie_names": sorted(cookies),
                "session_identity": session_identity,
            },
        }

    def implicit_http_handler(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        forwarded = {
            str(key): value
            for key, value in arguments.items()
            if str(key) not in {"session", "session_id", "cleanup_for"}
        }
        key = http_session_key(task, arguments.get("session_identity"))
        with http_sessions_lock:
            http_sessions.setdefault(key, {})
        result = dict(http_session_handler(forwarded, task, provider))
        payload = dict(result.get("payload") or {})
        payload.pop("session_id", None)
        result["payload"] = payload
        result["summary"] = (
            f"HTTP {payload.get('status')}" if payload.get("status") else "HTTP request"
        )
        return result

    def browser_capability(
        allowed_operations: frozenset[str],
        *,
        forced_operation: str = "",
    ):
        def handler(arguments, task, provider):
            if browser is None:
                raise RuntimeError("browser capability is unavailable")
            operation = forced_operation or str(arguments.get("operation") or "inspect")
            if operation not in allowed_operations:
                return {
                    "kind": "browser_capability_error",
                    "status": "error",
                    "summary": (
                        f"browser operation {operation} is not allowed by this "
                        "capability"
                    ),
                    "payload": {"operation": operation},
                }
            forwarded = {
                str(key): value
                for key, value in arguments.items()
                if str(key) != "session_id"
            }
            return browser({**forwarded, "operation": operation}, task, provider)

        return handler

    inspect_browser = browser_capability(
        frozenset(
            {
                "create",
                "navigate",
                "goto",
                "inspect",
                "dom",
                "content",
                "screenshot",
                "wait",
                "close",
                "list",
            }
        )
    )
    interact_browser = browser_capability(
        frozenset({"click", "fill", "press", "wait"})
    )
    evaluate_browser = browser_capability(
        frozenset({"evaluate"}),
        forced_operation="evaluate",
    )

    def sync_login_http_cookies(
        task: TaskSpec,
        url: str,
        cookies: Mapping[str, str],
        identity: str = "",
    ) -> None:
        origin = http_origin(url)
        with http_sessions_lock:
            stored = http_sessions.setdefault(
                http_session_key(task, identity),
                {},
            )
            stored[origin] = dict(cookies)

    session_login = build_browser_session_login_handler(
        browser_driver,
        cookie_sync=sync_login_http_cookies,
    )

    def cleanup_browser() -> None:
        close_all = getattr(browser_driver, "close_all", None)
        if callable(close_all):
            close_all()

    def cleanup_web_runtime() -> None:
        cleanup_browser()
        with http_sessions_lock:
            http_sessions.clear()

    def process(arguments, task, provider):
        return _process_handler(
            arguments,
            task,
            provider,
            runner=active_process_runner,
            workspace=workspace,
        )

    def quickjs_execute(arguments, task, provider):
        del task, provider
        runner = process_runner or LocalProcessRunner()
        try:
            result = runner.run(
                ["qjs", "-e", str(arguments["script"])],
                cwd=str(workspace),
            )
        except ToolTimeoutError as exc:
            return {
                "kind": "quickjs_error",
                "status": "error",
                "error_code": "timeout",
                "retryable": True,
                "summary": str(exc),
                "payload": {
                    "stdout": exc.stdout,
                    "stderr": exc.stderr,
                    "timed_out": True,
                    "partial_output": bool(exc.stdout or exc.stderr),
                    "stdout_truncated": exc.stdout_truncated,
                    "stderr_truncated": exc.stderr_truncated,
                },
            }
        return {
            "kind": "quickjs_result",
            "status": "ok" if result.exit_code == 0 else "error",
            "summary": readable_excerpt(
                result.stdout or result.stderr or "quickjs completed",
                limit=500,
            ),
            "payload": {
                "exit_code": result.exit_code,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "stdout_truncated": bool(
                    getattr(result, "stdout_truncated", False)
                ),
                "stderr_truncated": bool(
                    getattr(result, "stderr_truncated", False)
                ),
            },
        }

    def python_execute(arguments, task, provider):
        del task, provider
        runner = active_process_runner or LocalProcessRunner()
        requested_timeout = arguments.get("timeout")
        try:
            result = _bounded_process_run(
                runner,
                [python_binary, "-c", str(arguments["script"])],
                cwd=str(workspace),
                timeout_seconds=requested_timeout,
            )
        except ToolTimeoutError as exc:
            return {
                "kind": "python_error",
                "status": "error",
                "error_code": "timeout",
                "retryable": True,
                "summary": str(exc),
                "payload": {
                    "stdout": exc.stdout,
                    "stderr": exc.stderr,
                    "timed_out": True,
                    "partial_output": bool(exc.stdout or exc.stderr),
                    "stdout_truncated": exc.stdout_truncated,
                    "stderr_truncated": exc.stderr_truncated,
                },
            }
        return {
            "kind": "python_result",
            "status": "ok" if result.exit_code == 0 else "error",
            **({"error_code": "tool_crashed"} if result.exit_code != 0 else {}),
            "summary": readable_excerpt(
                result.stdout
                or result.stderr
                or f"python exited {result.exit_code}",
                limit=500,
            ),
            "payload": {
                "exit_code": result.exit_code,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "stdout_truncated": bool(
                    getattr(result, "stdout_truncated", False)
                ),
                "stderr_truncated": bool(
                    getattr(result, "stderr_truncated", False)
                ),
            },
        }
    external_handlers = (
        build_external_domain_handlers(
            active_process_runner,
            workspace=workspace,
        )
        if active_process_runner is not None
        else {}
    )
    process_sessions: dict[str, Any] = {}
    process_sessions_lock = RLock()

    def cleanup_process_sessions() -> None:
        with process_sessions_lock:
            sessions = tuple(process_sessions.values())
            process_sessions.clear()
        for session in sessions:
            session.close()

    def shell_exec(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del provider
        key = f"{session_scope_id(task)}:default"
        with process_sessions_lock:
            session = process_sessions.get(key)
            if session is None:
                session = _open_shell_session(
                    active_process_runner,
                    workspace=workspace,
                    timeout_seconds=float(arguments.get("timeout") or 300),
                )
                process_sessions[key] = session
        try:
            requested_timeout = arguments.get("timeout")
            run_line_kwargs: dict[str, Any] = {}
            if requested_timeout is not None and not isinstance(requested_timeout, bool):
                try:
                    parsed_timeout = float(requested_timeout)
                except (TypeError, ValueError, OverflowError):
                    parsed_timeout = 0.0
                if parsed_timeout > 0:
                    run_line_kwargs["timeout_seconds"] = parsed_timeout
            output = session.run_line(
                str(arguments["command"]),
                **run_line_kwargs,
            )
        except ToolTimeoutError as exc:
            return {
                "kind": "shell_error",
                "status": "error",
                "error_code": "timeout",
                "retryable": True,
                "summary": str(exc),
                "payload": {
                    "stdout": exc.stdout,
                    "stderr": exc.stderr,
                    "timed_out": True,
                    "partial_output": bool(exc.stdout or exc.stderr),
                    "stdout_truncated": exc.stdout_truncated,
                    "stderr_truncated": exc.stderr_truncated,
                },
            }
        exit_code = int(getattr(session, "last_exit_code", 0))
        failed_summary = (
            "shell exited 127: command not found\n"
            if exit_code == 127
            else "shell exited 126: command is not executable\n"
            if exit_code == 126
            else f"shell exited {exit_code}\n"
        )
        return {
            "kind": "shell_result",
            "status": "ok" if exit_code == 0 else "error",
            **({"error_code": "tool_crashed"} if exit_code != 0 else {}),
            "summary": readable_excerpt(
                output if exit_code == 0 else failed_summary + output,
                limit=500,
            ),
            "payload": {
                "stdout": output,
                "stderr": str(getattr(session, "last_stderr", "") or ""),
                "exit_code": exit_code,
                "stdout_truncated": bool(
                    getattr(session, "last_output_truncated", False)
                    or getattr(session, "last_stdout_truncated", False)
                ),
                "stderr_truncated": bool(
                    getattr(session, "last_stderr_truncated", False)
                ),
            },
        }

    web_caps = (
        _descriptor(
            "web.http.request",
            ("web", "http"),
            "Perform an HTTP web request using the task-scoped persistent cookie jar. Put form/API fields in body and headers; cookies persist across calls without session handles. GET/HEAD/OPTIONS are read-only; write methods require approval and mutation cleanup.",
            scope_type="network",
            risk="medium",
            supports_cleanup=True,
            metadata={
                "implicit_session": True,
                "retry_policy": {"max_attempts": 2, "backoff_ms": 100, "read_only_only": True},
                "effect_policy": {"argument": "method", "default_argument": "GET", "default_effect": "external_side_effect", "rules": [{"values": ["GET", "HEAD", "OPTIONS"], "effect_class": "read_only"}]},
            },
            input_schema={
                "url": {"type": "string", "required": True},
                "method": {"type": "string", "required": False},
                "headers": {"type": "object", "required": False},
                "body": {"type": "string", "required": False},
                "timeout": {"type": "number", "required": False},
                "session_identity": {"type": "string", "required": False},
            },
        ),
        _descriptor(
            "api.http.request",
            ("api", "http"),
            "Call an HTTP API endpoint. Write methods require approval and mutation cleanup.",
            scope_type="network",
            risk="medium",
            supports_cleanup=True,
            metadata={
                "implicit_session": True,
                "retry_policy": {"max_attempts": 2, "backoff_ms": 100, "read_only_only": True},
                "effect_policy": {"argument": "method", "default_argument": "GET", "default_effect": "external_side_effect", "rules": [{"values": ["GET", "HEAD", "OPTIONS"], "effect_class": "read_only"}]},
            },
            input_schema={
                "url": {"type": "string", "required": True},
                "method": {"type": "string", "required": False},
                "headers": {"type": "object", "required": False},
                "body": {"type": "string", "required": False},
                "timeout": {"type": "number", "required": False},
                "session_identity": {"type": "string", "required": False},
            },
        ),
    )
    web_caps += browser_base_capabilities()
    packs = [
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="web-api",
                domains=("web", "api", "http"),
                description="Web and API request capability.",
                capabilities=web_caps,
            ),
            {},
            capability_handlers={
                "web.http.request": {
                    CapabilityProviderKind.PYTHON_RUNTIME: implicit_http_handler,
                },
                "api.http.request": {
                    CapabilityProviderKind.PYTHON_RUNTIME: implicit_http_handler,
                },
                **(
                    {
                        "web.browser.inspect": {
                            CapabilityProviderKind.PYTHON_RUNTIME: inspect_browser,
                        },
                        "web.session.login": {
                            CapabilityProviderKind.PYTHON_RUNTIME: session_login,
                        },
                        "web.browser.evaluate": {
                            CapabilityProviderKind.PYTHON_RUNTIME: evaluate_browser,
                        },
                        "web.browser.interact": {
                            CapabilityProviderKind.PYTHON_RUNTIME: interact_browser,
                        }
                    }
                    if browser is not None
                    else {}
                ),
            },
            cleanup=cleanup_web_runtime,
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="exec-whitebox",
                domains=("exec", "whitebox", "source"),
                description="Generic process execution and workspace source audit.",
                capabilities=(
                    _descriptor(
                        "shell.exec",
                        ("shell", "exec"),
                        "Execute a raw shell command in the task-scoped workspace. Every shell.exec command is treated as side-effecting and can require baseline, cleanup and same-target readback. For a single standard CLI binary prefer exec.process.run (its argv policy exposes which executables are read-only), and for target HTTP prefer web.http.request or web.session.login.",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="high",
                        metadata={
                            "tool_catalog": PROFESSIONAL_TOOL_CATALOG,
                            "raw_execution": True,
                        },
                        provider_chain=(
                            CapabilityProviderKind.CONTAINER_PROCESS,
                            CapabilityProviderKind.NATIVE_PROCESS,
                        ),
                        input_schema={
                            "command": {"type": "string", "required": True},
                            "timeout": {"type": "number", "required": False},
                        },
                    ),
                    _descriptor(
                        "exec.process.run",
                        ("exec",),
                        "Run a single installed security CLI through the configured execution environment. Only executables listed as read_only by this capability's argv effect policy avoid mutation handling; curl, wget, python3 and unknown/custom binaries are external_side_effect even when arguments look like a GET. For authorized target HTTP reads use web.http.request, which stores response bytes as evidence artifacts; use shell.exec for compound shell expressions or pipes.",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="high",
                        supports_cleanup=True,
                        metadata={
                            "effect_policy": PROCESS_EFFECT_POLICY,
                            "tool_catalog": PROFESSIONAL_TOOL_CATALOG,
                            "raw_execution": True,
                        },
                        provider_chain=(
                            CapabilityProviderKind.CONTAINER_PROCESS,
                            CapabilityProviderKind.NATIVE_PROCESS,
                        ),
                        input_schema={
                            "argv": {"type": "array", "required": True},
                            "cwd": {
                                "type": "string",
                                "required": False,
                                "description": (
                                    "Optional working directory relative to the "
                                    "task workspace root (or an absolute path that "
                                    "still resolves inside it). Never use host, "
                                    "session, or sibling artifact directories."
                                ),
                            },
                            "timeout": {"type": "number", "required": False},
                        },
                    ),
                    _descriptor(
                        "whitebox.file.read",
                        ("whitebox", "source"),
                        "Read one workspace source file, not a directory or archive. Use a directory-aware or archive capability when the material is a tree.",
                        scope_type="workspace",
                        input_schema={
                            "path": {"type": "string", "required": True, "description": "Path to one workspace file; directory paths return a structured directory error."},
                        },
                    ),
                    python_base_capability(python_binary),
                    CapabilityDescriptor(
                        capability_id="quickjs.execute",
                        domains=("quickjs", "compute", "exec"),
                        description=(
                            "Execute a bounded JavaScript snippet in the configured "
                            "QuickJS runtime."
                        ),
                        input_schema={
                            "script": {"type": "string", "required": True},
                        },
                        scope_type="none",
                        requires_scope=False,
                        effect_class=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="high",
                        supports_cleanup=True,
                        provider_chain=(CapabilityProviderKind.QUICKJS_RUNTIME,),
                        metadata={"binary": "qjs", "raw_execution": True},
                    ),
                    *workspace_git_capabilities(),
                ),
            ),
            {},
            capability_handlers={
                **(
                    {
                        "shell.exec": {active_process_provider: shell_exec},
                        "exec.process.run": {active_process_provider: process},
                        "python.execute": {active_process_provider: python_execute},
                    }
                    if active_process_runner is not None
                    else {}
                ),
                "whitebox.file.read": {
                    CapabilityProviderKind.PYTHON_RUNTIME: workspace_primitive(
                        _file_read_handler
                    ),
                },
                "quickjs.execute": {
                    CapabilityProviderKind.QUICKJS_RUNTIME: quickjs_execute,
                },
                **build_workspace_git_handlers(
                    workspace,
                    active_process_runner,
                    active_process_provider if active_process_runner is not None else None,
                ),
            },
            cleanup=cleanup_process_sessions,
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="crypto",
                domains=("cryptography", "crypto"),
                description="Encoding, hashing, classical transforms and number-theory primitives.",
                capabilities=(
                    _descriptor(
                        "crypto.transform",
                        ("cryptography", "crypto"),
                        "Encode or decode base64, base32, base85, hex and URL data; compute md5, sha1, sha256 and sha512 hashes; apply ROT13, Caesar, XOR, gzip or zlib transforms to challenge data.",
                        input_schema={
                            "operation": {
                                "type": "string",
                                "required": True,
                                "enum": [
                                    "base64_decode", "base64_encode",
                                    "base32_decode", "base32_encode",
                                    "base85_decode", "base85_encode",
                                    "hex_decode", "hex_encode",
                                    "url_decode", "url_encode",
                                    "rot13", "caesar_encode", "caesar_decode", "xor",
                                    "md5", "sha1", "sha256", "sha512",
                                    "gzip_decompress", "zlib_decompress",
                                ],
                            },
                            "data": {"type": "string", "required": True},
                            "key": {"type": ["integer", "string"], "required": False},
                            "shift": {"type": "integer", "required": False},
                        },
                    ),
                    _descriptor(
                        "crypto.number_theory",
                        ("cryptography", "crypto", "math"),
                        "Factor integers, test primality and compute gcd/lcm, modular inverse or modular exponentiation.",
                        input_schema={
                            "operation": {
                                "type": "string",
                                "required": True,
                                "enum": ["factor", "is_prime", "gcd", "lcm", "modinv", "modexp"],
                            },
                            "values": {"type": "array", "required": True},
                        },
                    ),
                ),
            ),
            {},
            capability_handlers={
                "crypto.transform": {CapabilityProviderKind.PYTHON_RUNTIME: crypto_transform},
                "crypto.number_theory": {CapabilityProviderKind.PYTHON_RUNTIME: crypto_number_theory},
            },
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="binary-re",
                domains=("binary", "reverse"),
                description="Binary identity, ELF/PE metadata, entropy, hashes and string extraction.",
                capabilities=(
                    _descriptor(
                        "binary.inspect",
                        ("binary", "reverse"),
                        "Identify one binary file, hash it, calculate entropy, inspect ELF metadata and extract bounded strings. Directory paths are invalid; use discovery.source.index for directory trees.",
                        scope_type="workspace",
                        input_schema={
                            "path": {"type": "string", "required": False},
                            "data": {"type": "string", "required": False},
                            "base64": {"type": "string", "required": False},
                        },
                    ),
                    _descriptor(
                        "binary.strings",
                        ("binary", "reverse"),
                        "Extract bounded ASCII and UTF-16LE printable strings from one binary file. Directory paths are invalid; use discovery.source.index for directory trees.",
                        scope_type="workspace",
                        input_schema={
                            "path": {"type": "string", "required": False},
                            "data": {"type": "string", "required": False},
                            "base64": {"type": "string", "required": False},
                            "min_length": {"type": "integer", "required": False, "minimum": 1},
                            "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": 1000},
                            "encoding": {"type": "string", "enum": ["ascii", "utf16le", "both"], "required": False},
                        },
                    ),
                    _descriptor(
                        "binary.disassemble",
                        ("binary", "reverse"),
                        "Disassemble a workspace binary with objdump, or request mode=decompile to obtain bounded function pseudocode through r2 pdc while preserving read-only artifact capture.",
                        scope_type="workspace",
                        metadata={
                            "binary": "objdump",
                            "optional_binaries": ("r2",),
                        },
                        input_schema={
                            "path": {"type": "string", "required": True},
                            "start_address": {"type": "string", "required": False},
                            "stop_address": {"type": "string", "required": False},
                            "mode": {
                                "type": "string",
                                "required": False,
                                "enum": ["disassembly", "decompile"],
                            },
                            "function": {"type": "string", "required": False},
                            "limit": {
                                "type": "integer",
                                "required": False,
                                "minimum": 1,
                                "maximum": 3,
                            },
                        },
                    ),
                    _descriptor(
                        "binary.symbols",
                        ("binary", "reverse"),
                        "List binary symbols and dynamic symbols with readelf.",
                        scope_type="workspace",
                        metadata={"binary": "readelf"},
                        input_schema={"path": {"type": "string", "required": True}},
                    ),
                    _descriptor(
                        "binary.security",
                        ("binary", "reverse"),
                        "Inspect binary exploit mitigations with checksec.",
                        scope_type="workspace",
                        metadata={"binary": "checksec"},
                        input_schema={"path": {"type": "string", "required": True}},
                    ),
                ),
            ),
            {},
            capability_handlers={
                "binary.inspect": {
                    CapabilityProviderKind.PYTHON_RUNTIME: binary_inspect_handler
                },
                "binary.strings": {
                    CapabilityProviderKind.PYTHON_RUNTIME: binary_strings_handler
                },
                **(
                    {
                        "binary.disassemble": {
                            active_process_provider: external_handlers[
                                "binary.disassemble"
                            ]
                        },
                        "binary.symbols": {
                            active_process_provider: external_handlers["binary.symbols"]
                        },
                        "binary.security": {
                            active_process_provider: external_handlers[
                                "binary.security"
                            ]
                        },
                    }
                    if external_handlers
                    else {}
                ),
            },
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="forensics",
                domains=("forensics",),
                description="Artifact identification, hashing, entropy, metadata and embedded-signature offsets.",
                capabilities=(
                    _descriptor(
                        "forensics.inspect",
                        ("forensics",),
                        "Identify and hash one evidence file and report entropy, filesystem metadata and embedded file signatures. Directory paths are invalid; use discovery.source.index for directory trees.",
                        scope_type="workspace",
                        input_schema={
                            "path": {"type": "string", "required": False},
                            "data": {"type": "string", "required": False},
                            "base64": {"type": "string", "required": False},
                        },
                    ),
                    _descriptor(
                        "forensics.metadata",
                        ("forensics", "metadata"),
                        "Read bounded artifact metadata as JSON with exiftool.",
                        scope_type="workspace",
                        metadata={"binary": "exiftool"},
                        input_schema={"path": {"type": "string", "required": True}},
                    ),
                    _descriptor(
                        "forensics.pcap.summary",
                        ("forensics", "network"),
                        "Summarize a packet capture protocol hierarchy with tshark.",
                        scope_type="workspace",
                        metadata={"binary": "tshark"},
                        input_schema={"path": {"type": "string", "required": True}},
                    ),
                ),
            ),
            {},
            capability_handlers={
                "forensics.inspect": {
                    CapabilityProviderKind.PYTHON_RUNTIME: forensics_inspect_handler
                },
                **(
                    {
                        "forensics.metadata": {
                            active_process_provider: external_handlers[
                                "forensics.metadata"
                            ]
                        },
                        "forensics.pcap.summary": {
                            active_process_provider: external_handlers[
                                "forensics.pcap.summary"
                            ]
                        },
                    }
                    if external_handlers
                    else {}
                ),
            },
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="ctf",
                domains=("ctf", "challenge", "flags"),
                description="Generic challenge inspection, archive listing and flag-candidate discovery. Candidates still require platform/evaluator validation.",
                capabilities=(
                    _descriptor(
                        "ctf.archive.list",
                        ("ctf", "challenge"),
                        "List entries in one ZIP or TAR archive file without extracting or executing content. Directory paths are invalid; use discovery.source.index for directory trees.",
                        scope_type="workspace",
                        input_schema={
                            "path": {"type": "string", "required": False},
                            "data": {"type": "string", "required": False},
                            "base64": {"type": "string", "required": False},
                        },
                    ),
                    _descriptor(
                        "ctf.flag.scan",
                        ("ctf", "challenge", "flags"),
                        "Scan one workspace file, inline data, or base64 for flag-like candidates using generic patterns or an operator-supplied regex. A candidate is not an accepted result. Directory paths are invalid; use discovery.source.index for directory trees.",
                        scope_type="workspace",
                        input_schema={
                            "path": {"type": "string", "required": False},
                            "data": {"type": "string", "required": False},
                            "base64": {"type": "string", "required": False},
                            "pattern": {"type": "string", "required": False},
                            "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": 100},
                        },
                    ),
                ),
            ),
            {},
            capability_handlers={
                "ctf.archive.list": {
                    CapabilityProviderKind.PYTHON_RUNTIME: archive_list_handler
                },
                "ctf.flag.scan": {
                    CapabilityProviderKind.PYTHON_RUNTIME: ctf_flag_scan_handler
                },
            },
        ),
        *(
            (
                CapabilityPack(
                    CapabilityPackDefinition(
                        pack_id="mcp",
                        domains=("mcp", "remote"),
                        description="Approved remote MCP tool catalog.",
                        capabilities=tuple(
                            CapabilityDescriptor(
                                capability_id=tool.capability_id,
                                domains=("mcp", "remote"),
                                description=tool.description,
                                input_schema=dict(tool.input_schema),
                                scope_type=tool.scope_type,
                                requires_scope=(tool.scope_type != "none"),
                                effect_class=tool.effect_class,
                                supports_cleanup=(
                                    tool.effect_class != EffectClass.READ_ONLY
                                ),
                                risk=tool.risk,
                                provider_chain=(CapabilityProviderKind.REMOTE_MCP,),
                                metadata=(
                                    {"target_argument": tool.target_argument}
                                    if tool.target_argument
                                    else {}
                                ),
                            )
                            for tool in mcp_tools
                        ),
                    ),
                    {},
                    capability_handlers={
                        tool.capability_id: {
                            CapabilityProviderKind.REMOTE_MCP: _mcp_handler(tool),
                        }
                        for tool in mcp_tools
                    },
                ),
            )
            if mcp_tools
            else ()
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="host-ad",
                domains=("host", "active_directory", "ad"),
                description="Host process and AD directory query capability.",
                capabilities=(
                    _descriptor(
                        "host.process.run",
                        ("host",),
                        "Run a bounded host or remote-Kali process through the configured execution environment.",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="high",
                        supports_cleanup=True,
                        metadata={
                            "effect_policy": PROCESS_EFFECT_POLICY,
                            "raw_execution": True,
                        },
                        provider_chain=(
                            CapabilityProviderKind.CONTAINER_PROCESS,
                            CapabilityProviderKind.NATIVE_PROCESS,
                        ),
                        input_schema={
                            "argv": {"type": "array", "required": True},
                            "cwd": {"type": "string", "required": False},
                            "timeout": {"type": "number", "required": False},
                        },
                    ),
                    *(
                        (
                            _descriptor(
                                "ad.directory.lookup",
                                ("active_directory", "ad"),
                                "Query an authorized directory.",
                                input_schema={
                                    "query": {"type": "string", "required": True},
                                },
                            ),
                        )
                        if directory is not None
                        else ()
                    ),
                ),
            ),
            {},
            capability_handlers={
                "host.process.run": {
                    **(
                        {active_process_provider: process}
                        if active_process_runner is not None
                        else {}
                    )
                },
                **(
                    {
                        "ad.directory.lookup": {
                            CapabilityProviderKind.PYTHON_RUNTIME: directory,
                        }
                    }
                    if directory is not None
                    else {}
                ),
            },
        ),
    ]
    packs.extend(
        build_extended_security_packs(
            workspace=workspace,
            http_adapter=web_http_adapter,
            process_runner=active_process_runner,
            process_provider=active_process_provider,
        )
    )
    packs.extend(
        build_advanced_security_packs(
            workspace=workspace,
            process_runner=active_process_runner,
            process_provider=active_process_provider,
        )
    )
    if active_process_runner is not None:
        packs.extend(
            (
                build_reverse_depth_pack(
                    workspace,
                    process_runner=active_process_runner,
                ),
                build_vulnerability_active_pack(
                    workspace,
                    process_runner=active_process_runner,
                ),
            )
        )
    packs.extend(
        (
            build_adversarial_live_pack(
                workspace,
                process_runner=active_process_runner,
                process_provider=active_process_provider,
            ),
            build_network_tunnel_pack(
                workspace,
                process_runner=active_process_runner,
                process_provider=active_process_provider,
                probe_python_binary=remote_python_binary,
            ),
        )
    )
    packs.extend(
        build_recon_intel_packs(
            workspace=workspace,
            http_adapter=web_http_adapter,
            process_runner=active_process_runner,
            process_provider=active_process_provider,
            dns_resolver=dns_resolver,
        )
    )
    packs.append(build_osint_registry_pack(workspace=workspace))
    packs.append(build_api_transport_pack(workspace=workspace))
    packs.extend(build_crypto_analysis_packs())
    packs.append(build_host_ad_protocol_pack(http_adapter=web_http_adapter))
    packs.extend(
        (
            build_api_graphql_pack(workspace),
            build_source_graph_pack(workspace),
            build_binary_format_pack(workspace),
            build_sqlite_forensics_pack(workspace),
            build_crypto_rsa_pack(),
            build_cloud_iac_pack(workspace),
            build_repair_project_pack(workspace),
            build_ad_ldif_pack(workspace),
            build_dependency_lock_pack(workspace),
            build_container_config_pack(workspace),
            build_mobile_apk_pack(workspace),
            build_forensics_disk_pack(workspace),
            build_browser_forensics_pack(workspace),
            build_host_baseline_pack(workspace),
            build_api_contract_pack(workspace),
            build_pwn_core_pack(workspace),
            build_nmap_results_pack(workspace),
            build_sarif_osv_pack(workspace),
            build_forensics_export_pack(workspace),
            build_junit_evidence_pack(workspace),
        )
    )
    packs.extend(
        build_external_cli_packs(
            external_tools,
            runner=active_process_runner,
            workspace=workspace,
        )
    )
    packs.extend(
        load_installed_capability_packs(
            plugin_context(
                workspace=workspace,
                http_transport=http_transport,
                browser_driver=browser_driver,
                process_runner=active_process_runner,
                process_provider=active_process_provider,
                workspace_runtime_local=workspace_runtime_local,
            ),
            enabled=load_capability_plugins,
        )
    )
    packs.extend(extra_packs)
    packs = [apply_capability_output_kinds(pack) for pack in packs]
    if not workspace_runtime_local:
        remote_safe_packs: list[CapabilityPack] = []
        for pack in packs:
            explicit_handlers = dict(pack.capability_handlers)
            changed = False
            for capability in pack.definition.capabilities:
                if capability.scope_type != "workspace":
                    continue
                effective = {
                    **pack.handlers,
                    **explicit_handlers.get(capability.capability_id, {}),
                }
                if CapabilityProviderKind.PYTHON_RUNTIME in effective:
                    remote_handler = (
                        RemotePythonRuntimeProvider(
                            runner=active_process_runner,
                            workspace=workspace,
                            python_binary=remote_python_binary,
                            capability_id=capability.capability_id,
                        )
                        if remote_python_binary and active_process_runner is not None
                        else None
                    )
                    explicit_handlers[capability.capability_id] = {
                        **explicit_handlers.get(capability.capability_id, {}),
                        CapabilityProviderKind.PYTHON_RUNTIME: remote_handler,
                    }
                    changed = True
            remote_safe_packs.append(
                CapabilityPack(
                    definition=pack.definition,
                    handlers=pack.handlers,
                    capability_handlers=explicit_handlers,
                    cleanup=pack.cleanup,
                )
                if changed
                else pack
            )
        packs = remote_safe_packs
    return CapabilityPackRegistry(
        packs,
        resident_capability_ids=tuple(sorted(RESIDENT_BASE_CAPABILITY_IDS)),
        skill_search_enabled=True,
        skill_search_handler=skill_search_handler,
        initial_pack_ids=(),
        allowed_pack_ids=allowed_pack_ids,
    )
