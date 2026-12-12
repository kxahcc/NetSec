from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from http.cookies import SimpleCookie
from pathlib import Path
from threading import RLock
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
    TaskSpec,
)

from .capability_packs import CapabilityPack, CapabilityPackRegistry
from .providers import (
    BrowserAdapter,
    HttpAdapter,
    LocalProcessRunner,
    PersistentShellSession,
)


PROCESS_READ_ONLY_BINARIES = (
    "amass",
    "arp-scan",
    "binwalk",
    "cat",
    "dnsx",
    "exiftool",
    "feroxbuster",
    "file",
    "fping",
    "gobuster",
    "grep",
    "head",
    "httpx",
    "john",
    "jq",
    "katana",
    "masscan",
    "naabu",
    "nmap",
    "objdump",
    "openssl",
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
    "yq",
)

PROCESS_EFFECT_POLICY = {
    "argument": "argv",
    "argument_mode": "first_token_basename",
    "default_effect": "external_side_effect",
    "rules": [
        {
            "values": list(PROCESS_READ_ONLY_BINARIES),
            "effect_class": "read_only",
            "deny_tokens": ["--SCRIPT", "-SC"],
        }
    ],
}


def _read_bytes(arguments: Mapping[str, Any]) -> bytes:
    body = arguments.get("data")
    if body is not None:
        return body.encode("utf-8") if isinstance(body, str) else bytes(body)
    path = Path(str(arguments.get("path") or ""))
    return path.read_bytes()


def _http_handler(transport=None) -> Callable[..., Mapping[str, Any]]:
    adapter = HttpAdapter(transport=transport)

    def handler(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
        response = adapter.request(
            str(arguments.get("method") or "GET").upper(),
            str(arguments["url"]),
            headers=dict(arguments.get("headers") or {}),
            body=(str(arguments["body"]).encode("utf-8") if "body" in arguments else None),
            timeout=float(arguments.get("timeout") or 30),
        )
        return {
            "kind": "http_response",
            "status": "ok" if response.ok else "error",
            "target": str(arguments["url"]),
            "summary": f"HTTP {response.status}",
            "payload": {
                "status": response.status,
                "headers": response.headers,
                "body": response.body,
                "url": response.url,
            },
        }

    return handler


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
                "_task_id": str(getattr(task, "task_id", "default")),
            },
        )
        return {
            "kind": "browser",
            "status": result.status,
            "target": result.target,
            "summary": result.summary,
            "artifact_refs": (result.artifact,) if result.artifact else (),
            "payload": {
                **result.payload,
                "body": result.artifact_bytes,
            },
        }

    return handler


def _file_read_handler(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
    path = Path(str(arguments["path"]))
    body = path.read_bytes()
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
):
    del task, provider
    argv = tuple(str(item) for item in arguments.get("argv") or ())
    active_runner = runner or LocalProcessRunner(
        timeout_seconds=float(arguments.get("timeout") or 30)
    )
    result = active_runner.run(argv, cwd=arguments.get("cwd"))
    return {
        "kind": "process_result",
        "status": "ok" if result.exit_code == 0 else "error",
        "summary": f"process exited {result.exit_code}",
        "payload": {"stdout": result.stdout, "stderr": result.stderr},
    }


def _crypto_handler(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
    operation = str(arguments["operation"])
    data = str(arguments["data"])
    if operation == "base64_decode":
        value = base64.b64decode(data)
    elif operation == "base64_encode":
        value = base64.b64encode(data.encode("utf-8"))
    elif operation == "hex_decode":
        value = bytes.fromhex(data)
    elif operation == "sha256":
        value = hashlib.sha256(data.encode("utf-8")).hexdigest().encode("ascii")
    elif operation == "xor":
        key = int(arguments["key"])
        value = bytes(item ^ key for item in data.encode("utf-8"))
    else:
        raise ValueError(f"unsupported crypto operation: {operation}")
    return {
        "kind": "crypto_result",
        "status": "ok",
        "summary": f"crypto operation {operation}",
        "payload": {"body": value},
    }


def _binary_handler(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
    data = _read_bytes(arguments)
    magic = {b"\x7fELF": "elf", b"MZ": "pe", b"PK\x03\x04": "zip"}
    kind = next((name for signature, name in magic.items() if data.startswith(signature)), "unknown")
    strings = [
        item.decode("ascii", errors="replace")
        for item in re.findall(rb"[ -~]{4,}", data)[:32]
    ]
    return {
        "kind": "binary_summary",
        "status": "ok",
        "summary": f"binary format {kind}",
        "payload": {
            "format": kind,
            "sha256": hashlib.sha256(data).hexdigest(),
            "strings": strings,
        },
    }


def _forensics_handler(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
    data = _read_bytes(arguments)
    signatures = {
        b"\x89PNG\r\n\x1a\n": "png",
        b"%PDF-": "pdf",
        b"PK\x03\x04": "zip",
        b"\x7fELF": "elf",
    }
    kind = next((name for signature, name in signatures.items() if data.startswith(signature)), "unknown")
    return {
        "kind": "forensics_summary",
        "status": "ok",
        "summary": f"artifact identified as {kind}",
        "payload": {
            "media_type": kind,
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
        },
    }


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
    supports_cleanup: bool = False,
    metadata: Mapping[str, Any] | None = None,
) -> CapabilityDescriptor:
    return CapabilityDescriptor(
        capability_id=capability_id,
        domains=domains,
        description=description,
        input_schema=dict(input_schema or {}),
        scope_type=scope_type,
        effect_class=effect,
        risk=risk,
        supports_cleanup=supports_cleanup,
        metadata=dict(metadata or {}),
        provider_chain=(
            CapabilityProviderKind.PYTHON_RUNTIME,
            CapabilityProviderKind.NATIVE_PROCESS,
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
    extra_packs: tuple[CapabilityPack, ...] = (),
    allowed_pack_ids: tuple[str, ...] | None = None,
) -> CapabilityPackRegistry:
    web_http = _http_handler(http_transport)
    web_http_adapter = HttpAdapter(transport=http_transport)
    browser = _browser_handler(browser_driver)
    directory = _directory_handler(directory_query)
    http_sessions: dict[str, dict[str, dict[str, str]]] = {}
    http_sessions_lock = RLock()

    def http_origin(url: str) -> str:
        parsed = urlsplit(url)
        scheme = (parsed.scheme or "http").casefold()
        default_port = 443 if scheme == "https" else 80
        return f"{scheme}://{(parsed.hostname or '').casefold()}:{parsed.port or default_port}"

    def http_session_handler(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del provider
        key = f"{task.task_id}:{str(arguments.get('session_id') or 'default')}"
        with http_sessions_lock:
            stored = http_sessions.get(key)
            if stored is None:
                return {
                    "kind": "http_session_error",
                    "status": "error",
                    "summary": (
                        f"HTTP session {key} is unavailable; create it before "
                        "sending requests after pause, resume or restart"
                    ),
                    "payload": {"session_id": key, "session_missing": True},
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
        return {
            "kind": "http_response",
            "status": "ok" if response.ok else "error",
            "target": str(arguments["url"]),
            "summary": f"HTTP {response.status} session={key}",
            "payload": {
                "status": response.status,
                "headers": safe_headers,
                "body": response.body,
                "url": response.url,
                "session_id": key,
                "origin": origin,
                "cookie_names": sorted(cookies),
            },
        }

    def create_http_session(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del provider
        key = f"{task.task_id}:{str(arguments.get('session_id') or 'default')}"
        with http_sessions_lock:
            existed = key in http_sessions
            http_sessions.setdefault(key, {})
        return {
            "kind": "http_session",
            "status": "ok",
            "summary": f"HTTP session {'reused' if existed else 'created'}: {key}",
            "payload": {"session_id": key, "created": not existed},
        }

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
            return browser({**dict(arguments), "operation": operation}, task, provider)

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
            runner=process_runner,
        )
    process_sessions: dict[str, PersistentShellSession] = {}
    process_sessions_lock = RLock()

    def process_session_key(task: TaskSpec, arguments: Mapping[str, Any]) -> str:
        return f"{task.task_id}:{str(arguments.get('session_id') or 'default')}"

    def create_process_session(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del provider
        key = process_session_key(task, arguments)
        with process_sessions_lock:
            session = process_sessions.get(key)
            if session is None:
                session = PersistentShellSession(
                    argv=tuple(
                        str(item) for item in arguments.get("argv") or ()
                    )
                    or None,
                    cwd=str(arguments.get("cwd") or workspace),
                    env={
                        str(name): str(value)
                        for name, value in dict(arguments.get("env") or {}).items()
                    },
                    timeout_seconds=float(arguments.get("timeout") or 120),
                ).start()
                process_sessions[key] = session
        return {
            "kind": "process_session",
            "status": "ok",
            "summary": f"process session started: {key}",
            "payload": {"session_id": key},
        }

    def run_process_session(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del provider
        key = process_session_key(task, arguments)
        with process_sessions_lock:
            session = process_sessions.get(key)
        if session is None:
            return {
                "kind": "process_session_result",
                "status": "error",
                "summary": f"process session not found: {key}",
                "payload": {"session_id": key},
            }
        output = session.run_line(str(arguments["command"]))
        return {
            "kind": "process_session_result",
            "status": "ok",
            "summary": output[:500],
            "payload": {"session_id": key, "stdout": output},
        }

    def list_process_sessions(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del arguments, provider
        prefix = f"{task.task_id}:"
        with process_sessions_lock:
            ids = sorted(item for item in process_sessions if item.startswith(prefix))
        return {
            "kind": "process_sessions",
            "status": "ok",
            "summary": f"{len(ids)} process session(s)",
            "payload": {"sessions": ids},
        }

    def close_process_session(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del provider
        key = process_session_key(task, arguments)
        with process_sessions_lock:
            session = process_sessions.pop(key, None)
        if session is not None:
            session.close()
        return {
            "kind": "process_session",
            "status": "ok" if session is not None else "unknown",
            "summary": f"process session closed: {key}",
            "payload": {"session_id": key},
        }

    def cleanup_process_sessions() -> None:
        with process_sessions_lock:
            sessions = tuple(process_sessions.values())
            process_sessions.clear()
        for session in sessions:
            session.close()

    web_caps = (
        _descriptor(
            "web.http.request",
            ("web", "http"),
            "Perform an HTTP web request. Write methods require approval and mutation cleanup.",
            scope_type="network",
            risk="medium",
            supports_cleanup=True,
            metadata={"effect_policy": {"argument": "method", "default_argument": "GET", "default_effect": "external_side_effect", "rules": [{"values": ["GET", "HEAD", "OPTIONS"], "effect_class": "read_only"}]}},
            input_schema={
                "url": {"type": "string", "required": True},
                "method": {"type": "string", "required": False},
                "headers": {"type": "object", "required": False},
                "body": {"type": "string", "required": False},
                "timeout": {"type": "number", "required": False},
                "cleanup_for": {"type": "string", "required": False},
            },
        ),
        _descriptor(
            "api.http.request",
            ("api", "http"),
            "Call an HTTP API endpoint. Write methods require approval and mutation cleanup.",
            scope_type="network",
            risk="medium",
            supports_cleanup=True,
            metadata={"effect_policy": {"argument": "method", "default_argument": "GET", "default_effect": "external_side_effect", "rules": [{"values": ["GET", "HEAD", "OPTIONS"], "effect_class": "read_only"}]}},
            input_schema={
                "url": {"type": "string", "required": True},
                "method": {"type": "string", "required": False},
                "headers": {"type": "object", "required": False},
                "body": {"type": "string", "required": False},
                "timeout": {"type": "number", "required": False},
                "cleanup_for": {"type": "string", "required": False},
            },
        ),
        _descriptor(
            "web.http.session.create",
            ("web", "http", "session", "auth"),
            "Create an explicit HTTP cookie session. Sessions are process resources and must be recreated after pause, resume or restart.",
            input_schema={"session_id": {"type": "string", "required": True}},
        ),
        _descriptor(
            "web.http.session.request",
            ("web", "http", "session", "auth"),
            "Perform an HTTP request with persistent per-session cookies. Write methods require approval and mutation cleanup.",
            scope_type="network",
            risk="medium",
            supports_cleanup=True,
            metadata={"effect_policy": {"argument": "method", "default_argument": "GET", "default_effect": "external_side_effect", "rules": [{"values": ["GET", "HEAD", "OPTIONS"], "effect_class": "read_only"}]}},
            input_schema={
                "session_id": {"type": "string", "required": True},
                "url": {"type": "string", "required": True},
                "method": {"type": "string", "required": False},
                "headers": {"type": "object", "required": False},
                "body": {"type": "string", "required": False},
                "timeout": {"type": "number", "required": False},
                "cleanup_for": {"type": "string", "required": False},
            },
        ),
    )
    if browser is not None:
        web_caps += (
            _descriptor(
                "web.browser.inspect",
                ("web", "browser"),
                "Create, navigate or inspect a persistent browser session.",
                scope_type="network",
                metadata={
                    "target_free_operations": ["create", "close", "list"],
                    "session_scoped": True,
                },
                input_schema={
                    "operation": {"type": "string", "required": False},
                    "session_id": {"type": "string", "required": True},
                    "url": {"type": "string", "required": False},
                    "selector": {"type": "string", "required": False},
                },
            ),
            _descriptor(
                "web.browser.evaluate",
                ("web", "browser"),
                "Execute JavaScript in an existing browser session. Arbitrary JavaScript may cause target side effects, so approval and cleanup proof are required.",
                scope_type="network",
                effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                risk="high",
                supports_cleanup=True,
                metadata={"session_scoped": True},
                input_schema={
                    "session_id": {"type": "string", "required": True},
                    "expression": {"type": "string", "required": True},
                    "cleanup_for": {"type": "string", "required": False},
                },
            ),
            _descriptor(
                "web.browser.interact",
                ("web", "browser"),
                "Interact with a persistent browser session using click, fill, press or wait.",
                scope_type="network",
                effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                risk="high",
                supports_cleanup=True,
                metadata={
                    "session_scoped": True,
                    "effect_policy": {
                        "argument": "operation",
                        "default_effect": "external_side_effect",
                        "rules": [
                            {
                                "values": ["fill", "wait"],
                                "effect_class": "read_only",
                            }
                        ],
                    },
                },
                input_schema={
                    "operation": {"type": "string", "required": True},
                    "session_id": {"type": "string", "required": True},
                    "url": {"type": "string", "required": False},
                    "selector": {"type": "string", "required": False},
                    "value": {"type": "string", "required": False},
                    "expression": {"type": "string", "required": False},
                    "key": {"type": "string", "required": False},
                    "cleanup_for": {"type": "string", "required": False},
                },
            ),
        )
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
                    CapabilityProviderKind.PYTHON_RUNTIME: web_http,
                },
                "api.http.request": {
                    CapabilityProviderKind.PYTHON_RUNTIME: web_http,
                },
                "web.http.session.create": {
                    CapabilityProviderKind.PYTHON_RUNTIME: create_http_session,
                },
                "web.http.session.request": {
                    CapabilityProviderKind.PYTHON_RUNTIME: http_session_handler,
                },
                **(
                    {
                        "web.browser.inspect": {
                            CapabilityProviderKind.PYTHON_RUNTIME: inspect_browser,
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
                        "exec.process.run",
                        ("exec",),
                        "Run any installed security CLI through the configured execution environment, including nmap, ffuf, sqlmap, nuclei, curl, openssl, readelf, objdump, r2, gdb, binwalk and Python.",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="high",
                        supports_cleanup=True,
                        metadata={"effect_policy": PROCESS_EFFECT_POLICY},
                        input_schema={
                            "argv": {"type": "array", "required": True},
                            "cwd": {"type": "string", "required": False},
                            "timeout": {"type": "number", "required": False},
                            "cleanup_for": {"type": "string", "required": False},
                        },
                    ),
                    _descriptor(
                        "whitebox.file.read",
                        ("whitebox", "source"),
                        "Read a workspace source file.",
                        scope_type="workspace",
                        input_schema={
                            "path": {"type": "string", "required": True},
                        },
                    ),
                    _descriptor(
                        "exec.session.create",
                        ("exec", "session"),
                        "Create a persistent local shell session.",
                        input_schema={
                            "session_id": {"type": "string", "required": False},
                            "argv": {"type": "array", "required": False},
                            "cwd": {"type": "string", "required": False},
                            "env": {"type": "object", "required": False},
                            "timeout": {"type": "number", "required": False},
                        },
                    ),
                    _descriptor(
                        "exec.session.run",
                        ("exec", "session"),
                        "Run a command in an existing persistent shell session.",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="high",
                        supports_cleanup=True,
                        input_schema={
                            "session_id": {"type": "string", "required": False},
                            "command": {"type": "string", "required": True},
                            "cleanup_for": {"type": "string", "required": False},
                        },
                    ),
                    _descriptor(
                        "exec.session.list",
                        ("exec", "session"),
                        "List persistent shell sessions for the task.",
                        input_schema={
                            "session_id": {"type": "string", "required": False},
                        },
                    ),
                    _descriptor(
                        "exec.session.close",
                        ("exec", "session"),
                        "Close a persistent shell session.",
                        input_schema={
                            "session_id": {"type": "string", "required": False},
                        },
                    ),
                ),
            ),
            {},
            capability_handlers={
                "exec.process.run": {
                    CapabilityProviderKind.PYTHON_RUNTIME: process,
                    CapabilityProviderKind.NATIVE_PROCESS: process,
                },
                "whitebox.file.read": {
                    CapabilityProviderKind.PYTHON_RUNTIME: _file_read_handler,
                },
                "exec.session.create": {
                    CapabilityProviderKind.PYTHON_RUNTIME: create_process_session,
                },
                "exec.session.run": {
                    CapabilityProviderKind.PYTHON_RUNTIME: run_process_session,
                },
                "exec.session.list": {
                    CapabilityProviderKind.PYTHON_RUNTIME: list_process_sessions,
                },
                "exec.session.close": {
                    CapabilityProviderKind.PYTHON_RUNTIME: close_process_session,
                },
            },
            cleanup=cleanup_process_sessions,
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="crypto",
                domains=("cryptography", "crypto"),
                description="Cryptographic transform and decoding capability.",
                capabilities=(
                    _descriptor(
                        "crypto.transform",
                        ("cryptography", "crypto"),
                        "Decode, hash or transform challenge data.",
                        input_schema={
                            "operation": {
                                "type": "string",
                                "required": True,
                                "enum": [
                                    "base64_decode",
                                    "base64_encode",
                                    "hex_decode",
                                    "sha256",
                                    "xor",
                                ],
                            },
                            "data": {"type": "string", "required": True},
                            "key": {"type": "integer", "required": False},
                        },
                    ),
                ),
            ),
            {CapabilityProviderKind.PYTHON_RUNTIME: _crypto_handler},
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="binary-re",
                domains=("binary", "reverse"),
                description="Binary format, hash and strings inspection.",
                capabilities=(
                    _descriptor(
                        "binary.inspect",
                        ("binary", "reverse"),
                        "Inspect binary strings and format.",
                        scope_type="workspace",
                        input_schema={
                            "path": {"type": "string", "required": False},
                            "data": {"type": "string", "required": False},
                        },
                    ),
                ),
            ),
            {CapabilityProviderKind.PYTHON_RUNTIME: _binary_handler},
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="forensics",
                domains=("forensics",),
                description="Artifact identification and forensic hashing.",
                capabilities=(
                    _descriptor(
                        "forensics.inspect",
                        ("forensics",),
                        "Identify and hash an evidence artifact.",
                        scope_type="workspace",
                        input_schema={
                            "path": {"type": "string", "required": False},
                            "data": {"type": "string", "required": False},
                        },
                    ),
                ),
            ),
            {CapabilityProviderKind.PYTHON_RUNTIME: _forensics_handler},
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
                                effect_class=tool.effect_class,
                                risk=tool.risk,
                                provider_chain=(CapabilityProviderKind.REMOTE_MCP,),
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
                        metadata={"effect_policy": PROCESS_EFFECT_POLICY},
                        input_schema={
                            "argv": {"type": "array", "required": True},
                            "cwd": {"type": "string", "required": False},
                            "timeout": {"type": "number", "required": False},
                            "cleanup_for": {"type": "string", "required": False},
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
                    CapabilityProviderKind.NATIVE_PROCESS: process,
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
    packs.extend(extra_packs)
    return CapabilityPackRegistry(
        packs,
        initial_pack_ids=(),
        allowed_pack_ids=allowed_pack_ids,
    )
