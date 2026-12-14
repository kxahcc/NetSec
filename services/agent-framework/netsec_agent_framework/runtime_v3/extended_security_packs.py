from __future__ import annotations

import hashlib
import json
import re
import socket
import ssl
import time
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

import yaml

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
    TaskSpec,
)

from .capability_packs import CapabilityPack
from .providers import HttpAdapter


PROCESS_CHAIN = (
    CapabilityProviderKind.CONTAINER_PROCESS,
    CapabilityProviderKind.NATIVE_PROCESS,
)
PYTHON_CHAIN = (CapabilityProviderKind.PYTHON_RUNTIME,)


def _descriptor(
    capability_id: str,
    domains: tuple[str, ...],
    description: str,
    *,
    input_schema: Mapping[str, Any],
    scope_type: str,
    effect: EffectClass = EffectClass.READ_ONLY,
    risk: str = "low",
    provider_chain: tuple[CapabilityProviderKind, ...] = PYTHON_CHAIN,
    metadata: Mapping[str, Any] | None = None,
) -> CapabilityDescriptor:
    return CapabilityDescriptor(
        capability_id=capability_id,
        domains=domains,
        description=description,
        input_schema=dict(input_schema),
        scope_type=scope_type,
        effect_class=effect,
        risk=risk,
        provider_chain=provider_chain,
        metadata=dict(metadata or {}),
    )


def _workspace_path(workspace: Path, value: Any) -> Path:
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("path is required")
    root = workspace.resolve()
    if raw.replace("\\", "/").startswith("/workspace/"):
        raw = raw.replace("\\", "/").split("/workspace/", 1)[1]
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError("path is outside the task workspace") from exc
    return resolved


def _target_parts(value: str, *, default_port: int | None = None) -> tuple[str, int | None]:
    raw = value.strip()
    if not raw:
        raise ValueError("target is required")
    parsed = urlsplit(raw if "://" in raw else "//" + raw)
    host = parsed.hostname or ""
    if not host:
        raise ValueError("target host is required")
    port = parsed.port or default_port
    if parsed.scheme == "https" and port is None:
        port = 443
    elif parsed.scheme == "http" and port is None:
        port = 80
    return host, port


def _process_result(result: Any, *, kind: str) -> Mapping[str, Any]:
    exit_code = int(getattr(result, "exit_code", 1))
    return {
        "kind": kind,
        "status": "ok" if exit_code == 0 else "error",
        "summary": f"{kind} exited {exit_code}",
        "payload": {
            "exit_code": exit_code,
            "stdout": str(getattr(result, "stdout", "")),
            "stderr": str(getattr(result, "stderr", "")),
        },
    }


def build_extended_security_packs(
    *,
    workspace: Path,
    http_adapter: HttpAdapter,
    process_runner=None,
    process_provider: CapabilityProviderKind = CapabilityProviderKind.NATIVE_PROCESS,
) -> tuple[CapabilityPack, ...]:
    """Build baseline providers for every non-Web security direction."""

    def http_get(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        response = http_adapter.request(
            "GET",
            str(arguments["target"]),
            headers={
                str(key): str(value)
                for key, value in dict(arguments.get("headers") or {}).items()
            },
            timeout=float(arguments.get("timeout") or 30),
        )
        return {
            "kind": "osint_http_response",
            "status": "ok" if response.ok else "error",
            "target": response.url,
            "summary": f"HTTP {response.status}",
            "payload": {
                "status": response.status,
                "headers": response.headers,
                "body": response.body,
                "url": response.url,
            },
        }

    def dns_resolve(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        host, port = _target_parts(str(arguments["target"]))
        records = socket.getaddrinfo(host, port or 0, type=socket.SOCK_STREAM)
        addresses = sorted(
            {
                str(record[4][0])
                for record in records
                if isinstance(record, tuple) and len(record) >= 5 and record[4]
            }
        )
        return {
            "kind": "dns_records",
            "status": "ok",
            "target": str(arguments["target"]),
            "summary": f"{len(addresses)} address record(s)",
            "payload": {"host": host, "port": port, "addresses": addresses},
        }

    def tls_inspect(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        host, port = _target_parts(str(arguments["target"]), default_port=443)
        context = ssl.create_default_context()
        with socket.create_connection(
            (host, int(port or 443)),
            timeout=float(arguments.get("timeout") or 15),
        ) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                certificate = tls_socket.getpeercert()
                cipher = tls_socket.cipher()
                version = tls_socket.version()
        return {
            "kind": "tls_certificate",
            "status": "ok",
            "target": str(arguments["target"]),
            "summary": f"TLS {version} certificate inspected",
            "payload": {
                "host": host,
                "port": int(port or 443),
                "version": version,
                "cipher": cipher,
                "certificate": certificate,
            },
        }

    def tcp_probe(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        host, port = _target_parts(str(arguments["target"]))
        if port is None:
            raise ValueError("target port is required for a TCP probe")
        started = time.monotonic()
        with socket.create_connection(
            (host, int(port)),
            timeout=float(arguments.get("timeout") or 10),
        ):
            reachable = True
        return {
            "kind": "tcp_probe",
            "status": "ok" if reachable else "error",
            "target": str(arguments["target"]),
            "summary": f"TCP connect to {host}:{port}: open",
            "payload": {
                "host": host,
                "port": int(port),
                "reachable": reachable,
                "elapsed_ms": round((time.monotonic() - started) * 1000, 3),
            },
        }

    def entity_extract(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        if arguments.get("path"):
            text = _workspace_path(workspace, arguments["path"]).read_text(
                encoding="utf-8",
                errors="replace",
            )
        else:
            text = str(arguments.get("text") or "")
        patterns = {
            "urls": r"https?://[^\s<>'\"]+",
            "emails": r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}",
            "domains": r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b",
            "cves": r"\bCVE-\d{4}-\d{4,}\b",
            "sha256": r"\b[A-Fa-f0-9]{64}\b",
        }
        entities = {
            name: sorted(set(re.findall(pattern, text)))[:500]
            for name, pattern in patterns.items()
        }
        return {
            "kind": "osint_entities",
            "status": "ok",
            "summary": "source text entities extracted",
            "payload": entities,
        }

    def cloud_cli(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        if process_runner is None:
            raise RuntimeError("cloud provider requires an execution runner")
        provider_name = str(arguments.get("provider") or "").strip().lower()
        executable = {
            "aws": "aws",
            "azure": "az",
            "gcp": "gcloud",
            "kubernetes": "kubectl",
        }.get(provider_name)
        if executable is None:
            raise ValueError("unsupported cloud provider")
        argv = [str(item) for item in arguments.get("argv") or ()]
        if not argv or Path(argv[0]).name.casefold() != executable:
            raise ValueError(f"cloud argv must start with {executable}")
        result = process_runner.run(argv, cwd=str(workspace))
        return _process_result(result, kind="cloud_cli")

    def repair_write(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        path = _workspace_path(workspace, arguments["path"])
        content = str(arguments.get("content") or "")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return {
            "kind": "workspace_file",
            "status": "ok",
            "target": str(path),
            "summary": f"wrote {path.name}",
            "payload": {
                "path": str(path),
                "sha256": digest,
                "bytes": len(content.encode("utf-8")),
            },
        }

    def repair_replace(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        path = _workspace_path(workspace, arguments["path"])
        text = path.read_text(encoding="utf-8")
        old = str(arguments["old"])
        new = str(arguments["new"])
        expected = int(arguments.get("expected_occurrences") or 1)
        actual = text.count(old)
        if actual != expected:
            raise ValueError(f"expected {expected} occurrences, found {actual}")
        updated = text.replace(old, new)
        path.write_text(updated, encoding="utf-8")
        return {
            "kind": "workspace_patch",
            "status": "ok",
            "target": str(path),
            "summary": f"replaced {actual} occurrence(s) in {path.name}",
            "payload": {
                "path": str(path),
                "occurrences": actual,
                "sha256": hashlib.sha256(updated.encode("utf-8")).hexdigest(),
            },
        }

    def process_argv(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        if process_runner is None:
            raise RuntimeError("capability requires an execution runner")
        argv = [str(item) for item in arguments.get("argv") or ()]
        if not argv:
            raise ValueError("argv is required")
        cwd = _workspace_path(workspace, arguments.get("cwd") or ".")
        result = process_runner.run(argv, cwd=str(cwd))
        return _process_result(result, kind=str(arguments.get("kind") or "process"))

    def repair_test(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        forwarded = dict(arguments)
        forwarded["kind"] = "repair_test"
        return process_argv(forwarded, task, provider)

    def source_index(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        root = _workspace_path(workspace, arguments.get("path") or ".")
        files: list[dict[str, Any]] = []
        for item in root.rglob("*"):
            if not item.is_file() or len(files) >= 5000:
                continue
            try:
                size = item.stat().st_size
            except OSError:
                continue
            files.append(
                {
                    "path": str(item.relative_to(workspace.resolve())),
                    "suffix": item.suffix.casefold(),
                    "size": size,
                }
            )
        return {
            "kind": "source_index",
            "status": "ok",
            "target": str(root),
            "summary": f"indexed {len(files)} files",
            "payload": {"files": files},
        }

    def source_search(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        forwarded = {
            "argv": [
                "rg",
                "--line-number",
                "--no-heading",
                str(arguments["query"]),
                str(arguments.get("path") or "."),
            ],
            "cwd": ".",
            "kind": "source_search",
        }
        return process_argv(forwarded, task, provider)

    def patch_diff(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        forwarded = {
            "argv": ["git", "diff", "--", str(arguments.get("path") or ".")],
            "cwd": ".",
            "kind": "patch_diff",
        }
        return process_argv(forwarded, task, provider)

    def binary_rop(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        path = _workspace_path(workspace, arguments["path"])
        return process_argv(
            {"argv": ["ROPgadget", "--binary", str(path)], "kind": "rop_gadgets"},
            task,
            provider,
        )

    def pattern_generate(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        alphabet = str(arguments.get("alphabet") or "abcdefghijklmnopqrstuvwxyz")
        if len(alphabet) < 3 or len(set(alphabet)) != len(alphabet):
            raise ValueError("pattern alphabet requires at least three unique symbols")
        length = max(1, min(int(arguments.get("length") or 64), 1_000_000))
        value = "".join(
            alphabet[(index // (len(alphabet) ** 2)) % len(alphabet)]
            + alphabet[(index // len(alphabet)) % len(alphabet)]
            + alphabet[index % len(alphabet)]
            for index in range((length + 2) // 3)
        )[:length]
        return {
            "kind": "pwn_pattern",
            "status": "ok",
            "summary": "cyclic pattern generated",
            "payload": {"value": value},
        }

    def api_schema_inspect(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        if arguments.get("path"):
            raw = _workspace_path(workspace, arguments["path"]).read_text(
                encoding="utf-8",
                errors="replace",
            )
        else:
            raw = str(arguments.get("data") or "")
        try:
            document = json.loads(raw)
        except json.JSONDecodeError:
            document = yaml.safe_load(raw)
        if not isinstance(document, Mapping):
            raise ValueError("API schema must decode to an object")
        operations: list[dict[str, Any]] = []
        paths = document.get("paths")
        if isinstance(paths, Mapping):
            for path, methods in paths.items():
                if not isinstance(methods, Mapping):
                    continue
                for method, operation in methods.items():
                    if str(method).casefold() not in {
                        "get",
                        "post",
                        "put",
                        "patch",
                        "delete",
                        "head",
                        "options",
                        "trace",
                    }:
                        continue
                    row = {"path": str(path), "method": str(method).upper()}
                    if isinstance(operation, Mapping):
                        row["operation_id"] = str(operation.get("operationId") or "")
                        row["security"] = operation.get("security") or []
                    operations.append(row)
        return {
            "kind": "api_schema",
            "status": "ok",
            "summary": f"inspected {len(operations)} API operation(s)",
            "payload": {
                "openapi": document.get("openapi") or document.get("swagger") or "",
                "servers": document.get("servers") or [],
                "operations": operations,
            },
        }

    def telemetry_timeline(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        root = _workspace_path(workspace, arguments.get("path") or ".")
        rows: list[dict[str, Any]] = []
        for item in root.rglob("*"):
            if not item.is_file() or len(rows) >= 5000:
                continue
            stat = item.stat()
            rows.append(
                {
                    "path": str(item.relative_to(workspace.resolve())),
                    "mtime": stat.st_mtime,
                    "size": stat.st_size,
                }
            )
        rows.sort(key=lambda row: row["mtime"])
        return {
            "kind": "forensics_timeline",
            "status": "ok",
            "summary": f"built {len(rows)} file timeline row(s)",
            "payload": {"events": rows},
        }

    process_handlers = (
        {process_provider: process_argv} if process_runner is not None else {}
    )
    return (
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="recon",
                domains=("recon", "discovery", "network"),
                description="Scope-aware DNS, TLS, TCP and HTTP reconnaissance primitives.",
                capabilities=(
                    _descriptor(
                        "recon.dns.resolve",
                        ("recon", "dns"),
                        "Resolve an authorized target host.",
                        scope_type="network",
                        input_schema={"target": {"type": "string", "required": True}},
                    ),
                    _descriptor(
                        "recon.tls.inspect",
                        ("recon", "tls", "certificate"),
                        "Inspect an authorized TLS endpoint certificate.",
                        scope_type="network",
                        input_schema={
                            "target": {"type": "string", "required": True},
                            "timeout": {"type": "number", "required": False},
                        },
                    ),
                    _descriptor(
                        "recon.tcp.probe",
                        ("recon", "network"),
                        "Probe one authorized TCP endpoint.",
                        scope_type="network",
                        input_schema={
                            "target": {"type": "string", "required": True},
                            "timeout": {"type": "number", "required": False},
                        },
                    ),
                    _descriptor(
                        "recon.http.probe",
                        ("recon", "http"),
                        "Fetch one authorized HTTP endpoint for fingerprint evidence.",
                        scope_type="network",
                        input_schema={
                            "target": {"type": "string", "required": True},
                            "headers": {"type": "object", "required": False},
                        },
                    ),
                ),
            ),
            {},
            capability_handlers={
                "recon.dns.resolve": {CapabilityProviderKind.PYTHON_RUNTIME: dns_resolve},
                "recon.tls.inspect": {CapabilityProviderKind.PYTHON_RUNTIME: tls_inspect},
                "recon.tcp.probe": {CapabilityProviderKind.PYTHON_RUNTIME: tcp_probe},
                "recon.http.probe": {CapabilityProviderKind.PYTHON_RUNTIME: http_get},
            },
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="osint",
                domains=("osint", "source", "discovery"),
                description="Source-attributed public-resource fetch and entity extraction.",
                capabilities=(
                    _descriptor(
                        "osint.http.read",
                        ("osint", "http"),
                        "Read an authorized public source and preserve provenance.",
                        scope_type="network",
                        input_schema={
                            "target": {"type": "string", "required": True},
                            "headers": {"type": "object", "required": False},
                            "timeout": {"type": "number", "required": False},
                        },
                    ),
                    _descriptor(
                        "osint.entity.extract",
                        ("osint", "entity"),
                        "Extract URLs, domains, emails, CVEs and hashes from source text.",
                        scope_type="none",
                        input_schema={
                            "text": {"type": "string", "required": False},
                            "path": {"type": "string", "required": False},
                        },
                    ),
                ),
            ),
            {},
            capability_handlers={
                "osint.http.read": {CapabilityProviderKind.PYTHON_RUNTIME: http_get},
                "osint.entity.extract": {
                    CapabilityProviderKind.PYTHON_RUNTIME: entity_extract
                },
            },
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="cloud",
                domains=("cloud", "iam", "kubernetes"),
                description="Resource-scoped cloud and Kubernetes CLI execution baseline.",
                capabilities=(
                    _descriptor(
                        "cloud.cli.run",
                        ("cloud", "iam", "kubernetes"),
                        "Run an authorized aws, az, gcloud or kubectl command for one resource scope.",
                        scope_type="resource",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="high",
                        provider_chain=PROCESS_CHAIN,
                        input_schema={
                            "provider": {
                                "type": "string",
                                "required": True,
                                "enum": ["aws", "azure", "gcp", "kubernetes"],
                            },
                            "resource": {"type": "string", "required": True},
                            "argv": {"type": "array", "required": True},
                        },
                    ),
                ),
            ),
            {},
            capability_handlers=(
                {"cloud.cli.run": {process_provider: cloud_cli}}
                if process_runner is not None
                else {}
            ),
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="repair",
                domains=("repair", "whitebox", "source", "testing"),
                description="Workspace repair, exact replace and test execution baseline.",
                capabilities=(
                    _descriptor(
                        "repair.file.write",
                        ("repair", "source"),
                        "Write a workspace file.",
                        scope_type="workspace",
                        effect=EffectClass.MUTATING,
                        risk="medium",
                        input_schema={
                            "path": {"type": "string", "required": True},
                            "content": {"type": "string", "required": True},
                        },
                    ),
                    _descriptor(
                        "repair.file.replace",
                        ("repair", "source"),
                        "Replace an exact text occurrence in a workspace file.",
                        scope_type="workspace",
                        effect=EffectClass.MUTATING,
                        risk="medium",
                        input_schema={
                            "path": {"type": "string", "required": True},
                            "old": {"type": "string", "required": True},
                            "new": {"type": "string", "required": True},
                            "expected_occurrences": {
                                "type": "integer",
                                "required": False,
                            },
                        },
                    ),
                    _descriptor(
                        "repair.test.run",
                        ("repair", "testing"),
                        "Run a test or verification command in the workspace.",
                        scope_type="none",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="high",
                        provider_chain=PROCESS_CHAIN,
                        input_schema={
                            "argv": {"type": "array", "required": True},
                            "cwd": {"type": "string", "required": False},
                        },
                    ),
                ),
            ),
            {},
            capability_handlers={
                "repair.file.write": {CapabilityProviderKind.PYTHON_RUNTIME: repair_write},
                "repair.file.replace": {
                    CapabilityProviderKind.PYTHON_RUNTIME: repair_replace
                },
                **(
                    {"repair.test.run": dict(process_handlers)}
                    if process_handlers
                    else {}
                ),
            },
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="vulnerability-discovery",
                domains=("vulnerability_discovery", "whitebox", "source"),
                description="Source indexing, search and patch-diff baseline.",
                capabilities=(
                    _descriptor(
                        "discovery.source.index",
                        ("vulnerability_discovery", "source"),
                        "Index workspace files for vulnerability analysis.",
                        scope_type="none",
                        input_schema={"path": {"type": "string", "required": False}},
                    ),
                    _descriptor(
                        "discovery.source.search",
                        ("vulnerability_discovery", "source"),
                        "Search workspace source with ripgrep.",
                        scope_type="none",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="medium",
                        provider_chain=PROCESS_CHAIN,
                        input_schema={
                            "query": {"type": "string", "required": True},
                            "path": {"type": "string", "required": False},
                        },
                    ),
                    _descriptor(
                        "discovery.patch.diff",
                        ("vulnerability_discovery", "patch", "source"),
                        "Inspect the current workspace patch diff with git diff.",
                        scope_type="none",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="medium",
                        provider_chain=PROCESS_CHAIN,
                        input_schema={"path": {"type": "string", "required": False}},
                    ),
                ),
            ),
            {},
            capability_handlers={
                "discovery.source.index": {
                    CapabilityProviderKind.PYTHON_RUNTIME: source_index
                },
                **(
                    {
                        "discovery.source.search": {process_provider: source_search},
                        "discovery.patch.diff": {process_provider: patch_diff},
                    }
                    if process_runner is not None
                    else {}
                ),
            },
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="binary-pwn",
                domains=("binary", "pwn", "reverse"),
                description="Cyclic patterns, ROP discovery and process execution baseline.",
                capabilities=(
                    _descriptor(
                        "pwn.pattern.generate",
                        ("pwn", "binary"),
                        "Generate a deterministic cyclic pattern for crash-offset analysis.",
                        scope_type="none",
                        input_schema={
                            "length": {"type": "integer", "required": False},
                            "alphabet": {"type": "string", "required": False},
                        },
                    ),
                    _descriptor(
                        "pwn.rop.gadgets",
                        ("pwn", "reverse"),
                        "List ROP gadgets in a workspace binary.",
                        scope_type="workspace",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="medium",
                        provider_chain=PROCESS_CHAIN,
                        input_schema={"path": {"type": "string", "required": True}},
                    ),
                    _descriptor(
                        "pwn.process.run",
                        ("pwn", "binary"),
                        "Run a workspace binary or debugger command.",
                        scope_type="none",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="high",
                        provider_chain=PROCESS_CHAIN,
                        input_schema={
                            "argv": {"type": "array", "required": True},
                            "cwd": {"type": "string", "required": False},
                        },
                    ),
                ),
            ),
            {},
            capability_handlers={
                "pwn.pattern.generate": {
                    CapabilityProviderKind.PYTHON_RUNTIME: pattern_generate
                },
                **(
                    {
                        "pwn.rop.gadgets": {process_provider: binary_rop},
                        "pwn.process.run": {process_provider: process_argv},
                    }
                    if process_runner is not None
                    else {}
                ),
            },
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="api-schema",
                domains=("api", "schema", "openapi"),
                description="OpenAPI/Swagger schema inspection baseline.",
                capabilities=(
                    _descriptor(
                        "api.schema.inspect",
                        ("api", "schema", "openapi"),
                        "Project paths, methods and security declarations from OpenAPI/Swagger.",
                        scope_type="none",
                        input_schema={
                            "path": {"type": "string", "required": False},
                            "data": {"type": "string", "required": False},
                        },
                    ),
                ),
            ),
            {},
            capability_handlers={
                "api.schema.inspect": {
                    CapabilityProviderKind.PYTHON_RUNTIME: api_schema_inspect
                }
            },
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="adversarial",
                domains=("adversarial", "simulation", "telemetry"),
                description="Authorized adversarial command and telemetry baseline.",
                capabilities=(
                    _descriptor(
                        "adversarial.command.run",
                        ("adversarial", "simulation"),
                        "Run an authorized adversarial simulation command.",
                        scope_type="network",
                        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
                        risk="critical",
                        provider_chain=PROCESS_CHAIN,
                        input_schema={
                            "target": {"type": "string", "required": True},
                            "argv": {"type": "array", "required": True},
                            "cwd": {"type": "string", "required": False},
                        },
                    ),
                    _descriptor(
                        "adversarial.telemetry.timeline",
                        ("adversarial", "telemetry", "forensics"),
                        "Build a bounded file timeline from the task workspace.",
                        scope_type="none",
                        input_schema={"path": {"type": "string", "required": False}},
                    ),
                ),
            ),
            {},
            capability_handlers={
                **(
                    {"adversarial.command.run": {process_provider: process_argv}}
                    if process_runner is not None
                    else {}
                ),
                "adversarial.telemetry.timeline": {
                    CapabilityProviderKind.PYTHON_RUNTIME: telemetry_timeline
                },
            },
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="forensics-timeline",
                domains=("forensics", "timeline", "telemetry"),
                description="Workspace timeline baseline for bounded forensic analysis.",
                capabilities=(
                    _descriptor(
                        "forensics.timeline",
                        ("forensics", "timeline"),
                        "Build a bounded timestamped file timeline.",
                        scope_type="none",
                        input_schema={"path": {"type": "string", "required": False}},
                    ),
                ),
            ),
            {},
            capability_handlers={
                "forensics.timeline": {
                    CapabilityProviderKind.PYTHON_RUNTIME: telemetry_timeline
                }
            },
        ),
    )



