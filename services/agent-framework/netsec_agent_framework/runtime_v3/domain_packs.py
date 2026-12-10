from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable, Mapping

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
)

from .capability_packs import CapabilityPack, CapabilityPackRegistry
from .providers import BrowserAdapter, HttpAdapter, LocalProcessRunner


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
        result = adapter.execute(
            str(arguments.get("operation") or "navigate"),
            dict(arguments),
        )
        return {
            "kind": "browser",
            "status": result.status,
            "target": result.target,
            "summary": result.summary,
            "artifact_refs": (result.artifact,) if result.artifact else (),
            "payload": {"body": result.artifact_bytes},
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


def _process_handler(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
    argv = tuple(str(item) for item in arguments.get("argv") or ())
    result = LocalProcessRunner(
        timeout_seconds=float(arguments.get("timeout") or 30)
    ).run(argv, cwd=arguments.get("cwd"))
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
    scope_type: str = "none",
    effect: EffectClass = EffectClass.READ_ONLY,
    risk: str = "low",
    supports_cleanup: bool = False,
) -> CapabilityDescriptor:
    return CapabilityDescriptor(
        capability_id=capability_id,
        domains=domains,
        description=description,
        scope_type=scope_type,
        effect_class=effect,
        risk=risk,
        supports_cleanup=supports_cleanup,
        provider_chain=(
            CapabilityProviderKind.PYTHON_RUNTIME,
            CapabilityProviderKind.NATIVE_PROCESS,
        ),
    )


def build_domain_pack_registry(
    *,
    workspace: Path,
    http_transport=None,
    browser_driver=None,
    directory_query=None,
) -> CapabilityPackRegistry:
    web_http = _http_handler(http_transport)
    browser = _browser_handler(browser_driver)
    directory = _directory_handler(directory_query)
    web_caps = (
        _descriptor("web.http.request", ("web", "http"), "Perform an HTTP web request.", scope_type="network"),
        _descriptor("api.http.request", ("api", "http"), "Call an HTTP API endpoint.", scope_type="network"),
    )
    if browser is not None:
        web_caps += (
            _descriptor("web.browser.inspect", ("web", "browser"), "Inspect a web page in a browser.", scope_type="network"),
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
                **(
                    {
                        "web.browser.inspect": {
                            CapabilityProviderKind.PYTHON_RUNTIME: browser,
                        }
                    }
                    if browser is not None
                    else {}
                ),
            },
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
                        "Run a bounded local process.",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="high",
                    ),
                    _descriptor(
                        "whitebox.file.read",
                        ("whitebox", "source"),
                        "Read a workspace source file.",
                        scope_type="workspace",
                    ),
                ),
            ),
            {},
            capability_handlers={
                "exec.process.run": {
                    CapabilityProviderKind.PYTHON_RUNTIME: _process_handler,
                    CapabilityProviderKind.NATIVE_PROCESS: _process_handler,
                },
                "whitebox.file.read": {
                    CapabilityProviderKind.PYTHON_RUNTIME: _file_read_handler,
                },
            },
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="crypto",
                domains=("cryptography", "crypto"),
                description="Cryptographic transform and decoding capability.",
                capabilities=(
                    _descriptor("crypto.transform", ("cryptography", "crypto"), "Decode, hash or transform challenge data."),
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
                    _descriptor("binary.inspect", ("binary", "reverse"), "Inspect binary strings and format.", scope_type="workspace"),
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
                    _descriptor("forensics.inspect", ("forensics",), "Identify and hash an evidence artifact.", scope_type="workspace"),
                ),
            ),
            {CapabilityProviderKind.PYTHON_RUNTIME: _forensics_handler},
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
                        "Run a bounded host process.",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="high",
                    ),
                    *(
                        (
                            _descriptor(
                                "ad.directory.lookup",
                                ("active_directory", "ad"),
                                "Query an authorized directory.",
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
                    CapabilityProviderKind.NATIVE_PROCESS: _process_handler,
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
    return CapabilityPackRegistry(packs, initial_pack_ids=())
