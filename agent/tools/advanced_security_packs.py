from __future__ import annotations

import base64
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Mapping
from urllib.parse import urlsplit, urlunsplit

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
    TaskSpec,
)

from agent.tools.capability_packs import CapabilityPack
from agent.providers.providers import InteractiveProcessSession
from agent.runtime.session_scope import session_scope_id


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
        supports_cleanup=effect != EffectClass.READ_ONLY,
        risk=risk,
        provider_chain=provider_chain,
        metadata=dict(metadata or {}),
    )


def _workspace_path(workspace: Path, value: Any) -> Path:
    raw = str(value or ".").strip() or "."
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


def _json_input(arguments: Mapping[str, Any], workspace: Path) -> Any:
    raw = (
        _workspace_path(workspace, arguments["path"]).read_text(
            encoding="utf-8",
            errors="replace",
        )
        if arguments.get("path")
        else str(arguments.get("data") or "")
    )
    return json.loads(raw)


def build_advanced_security_packs(
    *,
    workspace: Path,
    process_runner=None,
    process_provider: CapabilityProviderKind = CapabilityProviderKind.NATIVE_PROCESS,
) -> tuple[CapabilityPack, ...]:
    """Wave 2 providers for provenance, dynamic sessions and identity analysis."""

    def osint_source_profile(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        raw = str(arguments["target"]).strip()
        parsed = urlsplit(raw if "://" in raw else "https://" + raw)
        if not parsed.hostname:
            raise ValueError("source URL requires a host")
        scheme = (parsed.scheme or "https").casefold()
        host = parsed.hostname.casefold()
        port = parsed.port
        normalized_netloc = host if port is None else f"{host}:{port}"
        path = parsed.path or "/"
        canonical = urlunsplit((scheme, normalized_netloc, path, "", ""))
        source_id = "src-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:20]
        query_keys = sorted(
            {pair.split("=", 1)[0] for pair in parsed.query.split("&") if pair}
        )
        return {
            "kind": "osint_source_profile",
            "status": "ok",
            "target": canonical,
            "summary": f"normalized source {host}",
            "payload": {
                "source_id": source_id,
                "canonical_url": canonical,
                "scheme": scheme,
                "host": host,
                "port": port,
                "path": path,
                "query_keys": query_keys,
                "observed_at": datetime.now(timezone.utc).isoformat(),
            },
        }

    def osint_source_correlate(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        claims = arguments.get("claims") or []
        if not isinstance(claims, list):
            raise ValueError("claims must be a list")
        grouped: dict[str, dict[str, float]] = {}
        for claim in claims:
            if not isinstance(claim, Mapping):
                continue
            value = str(claim.get("value") or "").strip().casefold()
            source = str(claim.get("source") or "").strip()
            if not value or not source:
                continue
            try:
                confidence = min(1.0, max(0.0, float(claim.get("confidence", 0.5))))
            except (TypeError, ValueError):
                confidence = 0.5
            sources = grouped.setdefault(value, {})
            sources[source] = max(confidence, sources.get(source, 0.0))
        groups = []
        for value, sources in sorted(grouped.items()):
            disagreement = 1.0
            for confidence in sources.values():
                disagreement *= 1.0 - confidence
            groups.append(
                {
                    "value": value,
                    "sources": sorted(sources),
                    "source_count": len(sources),
                    "combined_confidence": round(1.0 - disagreement, 4),
                    "source_confidences": {
                        key: round(confidence, 4)
                        for key, confidence in sorted(sources.items())
                    },
                }
            )
        return {
            "kind": "osint_correlation",
            "status": "ok",
            "summary": f"correlated {len(groups)} unique source claim(s)",
            "payload": {
                "groups": groups,
                "note": "combined_confidence measures source corroboration, not truth.",
            },
        }

    process_sessions: dict[str, InteractiveProcessSession] = {}
    sessions_lock = RLock()

    def cleanup_process_sessions() -> None:
        with sessions_lock:
            sessions = tuple(process_sessions.values())
            process_sessions.clear()
        for session in sessions:
            session.close()

    def _session_output(session: InteractiveProcessSession, data: bytes):
        return {
            "text": data.decode("utf-8", errors="replace"),
            "base64": base64.b64encode(data).decode("ascii"),
            "bytes": len(data),
            "alive": session.alive,
        }

    def pwn_process_session(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del provider
        operation = str(arguments.get("operation") or "").strip().lower()
        if operation not in {"start", "send", "receive", "exchange", "close"}:
            raise ValueError("unsupported process session operation")
        key = session_scope_id(task)
        timeout = max(0.01, min(float(arguments.get("timeout") or 5), 300))
        if operation == "start":
            if process_runner is None:
                raise RuntimeError("interactive process requires an execution runner")
            opener = getattr(process_runner, "open_process", None)
            if not callable(opener):
                raise RuntimeError("execution runner does not support interactive processes")
            argv = [str(item) for item in arguments.get("argv") or ()]
            if not argv:
                raise ValueError("start requires argv")
            cwd = _workspace_path(workspace, arguments.get("cwd") or ".")
            with sessions_lock:
                existing = process_sessions.pop(key, None)
            if existing is not None:
                existing.close()
            session = opener(
                argv,
                cwd=str(cwd),
                timeout_seconds=timeout,
            )
            with sessions_lock:
                process_sessions[key] = session
            return {
                "kind": "pwn_process_session",
                "status": "ok",
                "summary": "interactive process started",
                "payload": {
                    "operation": operation,
                    "state": "running" if session.alive else "exited",
                    "output": _session_output(session, b""),
                },
            }
        with sessions_lock:
            session = process_sessions.get(key)
        if session is None:
            return {
                "kind": "pwn_process_session",
                "status": "error",
                "summary": "no active task-scoped process session",
                "payload": {"operation": operation, "state": "missing"},
            }
        output = b""
        sent_bytes = 0
        if operation in {"send", "exchange"}:
            raw_data = arguments.get("data")
            encoding = str(arguments.get("encoding") or "text").strip().lower()
            if encoding == "base64":
                payload = base64.b64decode(str(raw_data or ""), validate=True)
            elif encoding == "text":
                payload = str(raw_data or "").encode("utf-8")
            else:
                raise ValueError("encoding must be text or base64")
            sent_bytes = session.send(
                payload,
                newline=bool(arguments.get("newline", True)),
            )
        if operation in {"receive", "exchange"}:
            output = session.receive(timeout)
        if operation == "close":
            session.close()
            with sessions_lock:
                process_sessions.pop(key, None)
        return {
            "kind": "pwn_process_session",
            "status": "ok",
            "summary": f"process session {operation}",
            "payload": {
                "operation": operation,
                "sent_bytes": sent_bytes,
                "state": (
                    "closed"
                    if operation == "close"
                    else "running" if session.alive else "exited"
                ),
                "output": _session_output(session, output),
            },
        }

    def adversarial_jsonl_analyze(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        raw = (
            _workspace_path(workspace, arguments["path"]).read_text(
                encoding="utf-8",
                errors="replace",
            )
            if arguments.get("path")
            else str(arguments.get("data") or "")
        )
        limit = max(1, min(int(arguments.get("limit") or 10_000), 100_000))
        events = []
        for line in raw.splitlines()[:limit]:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, Mapping):
                events.append(dict(event))
        def connector_name(event: Mapping[str, Any]) -> str:
            if "_path" in event or "id.orig_h" in event or "id.resp_h" in event:
                return "zeek"
            if "event_type" in event and any(
                key in event
                for key in ("flow_id", "src_ip", "dest_ip", "alert", "proto")
            ):
                return "suricata_eve"
            return str(
                event.get("provider")
                or event.get("service")
                or event.get("source")
                or "generic"
            )[:80]

        connector_by_event = [connector_name(event) for event in events]
        connector_counts = Counter(connector_by_event)
        provider_counts = Counter(
            str(
                event.get("provider")
                or event.get("service")
                or event.get("source")
                or connector_by_event[index]
            )[:120]
            for index, event in enumerate(events)
        )
        action_counts = Counter(
            str(event.get("action") or event.get("event") or event.get("eventName") or "unknown")
            for event in events
        )
        outcome_counts = Counter(
            str(event.get("outcome") or event.get("result") or event.get("status") or "unknown")
            for event in events
        )
        notable_tokens = {
            "error",
            "failure",
            "failed",
            "denied",
            "blocked",
            "unauthorized",
            "assume_role",
            "create_access_key",
            "delete",
        }
        detection_alerts: list[dict[str, Any]] = []
        endpoint_counts: Counter[str] = Counter()
        for index, event in enumerate(events):
            connector = connector_by_event[index]
            if connector == "suricata_eve" and str(event.get("event_type") or "") == "alert":
                alert = event.get("alert")
                alert = alert if isinstance(alert, Mapping) else {}
                detection_alerts.append(
                    {
                        "connector": connector,
                        "signature": str(alert.get("signature") or "")[:500],
                        "category": str(alert.get("category") or "")[:160],
                        "severity": alert.get("severity"),
                        "src_ip": str(event.get("src_ip") or "")[:160],
                        "dest_ip": str(event.get("dest_ip") or "")[:160],
                        "protocol": str(event.get("proto") or "")[:40],
                        "src_port": event.get("src_port"),
                        "dest_port": event.get("dest_port"),
                        "flow_id": str(event.get("flow_id") or "")[:160],
                    }
                )
            elif connector == "zeek" and str(event.get("_path") or "").casefold() in {
                "notice",
                "weird",
                "signature",
            }:
                detection_alerts.append(
                    {
                        "connector": connector,
                        "log": str(event.get("_path") or "")[:80],
                        "signature": str(
                            event.get("msg")
                            or event.get("note")
                            or event.get("signature")
                            or ""
                        )[:500],
                        "src_ip": str(event.get("id.orig_h") or "")[:160],
                        "dest_ip": str(event.get("id.resp_h") or "")[:160],
                        "protocol": str(event.get("proto") or "")[:40],
                        "src_port": event.get("id.orig_p"),
                        "dest_port": event.get("id.resp_p"),
                    }
                )
            for key in ("src_ip", "dest_ip", "id.orig_h", "id.resp_h"):
                value = str(event.get(key) or "").strip()
                if value:
                    endpoint_counts[value[:200]] += 1

        notable = [
            event
            for index, event in enumerate(events)
            if (connector_by_event[index] in {"suricata_eve", "zeek"} and str(
                event.get("event_type") or event.get("_path") or ""
            ).casefold() in {"alert", "notice", "weird", "signature"})
            or str(
                event.get("outcome")
                or event.get("result")
                or event.get("status")
                or ""
            ).casefold()
            in notable_tokens
            or any(
                token in str(event.get("action") or event.get("eventName") or "").casefold()
                for token in notable_tokens
            )
        ][:50]
        return {
            "kind": "adversarial_telemetry",
            "status": "ok",
            "summary": (
                f"summarized {len(events)} telemetry event(s) from "
                f"{len(connector_counts)} connector(s); {len(detection_alerts)} alert/notice row(s)"
            ),
            "payload": {
                "event_count": len(events),
                "connectors": dict(connector_counts.most_common()),
                "providers": dict(provider_counts.most_common()),
                "actions": dict(action_counts.most_common(50)),
                "outcomes": dict(outcome_counts.most_common()),
                "detection_alerts": detection_alerts[:100],
                "network_endpoints": [
                    {"value": value, "event_count": count}
                    for value, count in endpoint_counts.most_common(128)
                ],
                "notable_events": notable,
                "truncated_input": len(raw.splitlines()) > limit,
                "detection_rows_truncated": len(detection_alerts) > 100,
            },
        }

    def _values(entry: Mapping[str, Any], wanted: str) -> list[str]:
        for key, value in entry.items():
            if str(key).casefold() != wanted.casefold():
                continue
            if isinstance(value, list):
                return [str(item) for item in value]
            return [str(value)] if value is not None else []
        return []

    def ad_identity_analyze(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ):
        del task, provider
        document = _json_input(arguments, workspace)
        if isinstance(document, Mapping) and isinstance(document.get("entries"), list):
            entries = document["entries"]
        elif isinstance(document, Mapping):
            entries = [document]
        elif isinstance(document, list):
            entries = document
        else:
            raise ValueError("directory input must be an object or list")
        identities = []
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            names = _values(entry, "sAMAccountName") + _values(
                entry, "userPrincipalName"
            )
            if not names:
                names = _values(entry, "cn") or _values(entry, "name")
            uac_values = _values(entry, "userAccountControl")
            try:
                uac = int(uac_values[0], 0) if uac_values else 0
            except (TypeError, ValueError):
                uac = 0
            spns = _values(entry, "servicePrincipalName")
            constrained = _values(entry, "msDS-AllowedToDelegateTo")
            resource_based = _values(
                entry,
                "msDS-AllowedToActOnBehalfOfOtherIdentity",
            )
            admin_count = _values(entry, "adminCount")
            flags = []
            if spns:
                flags.append("kerberoast_candidate")
            if uac & 0x400000:
                flags.append("asrep_candidate")
            if uac & 0x80000:
                flags.append("unconstrained_delegation")
            if uac & 0x1000000:
                flags.append("protocol_transition")
            if constrained:
                flags.append("constrained_delegation")
            if resource_based:
                flags.append("resource_based_constrained_delegation")
            if uac & 0x20:
                flags.append("password_not_required")
            if admin_count and int(admin_count[0]) > 0:
                flags.append("admin_count_protected")
            identities.append(
                {
                    "identities": sorted(set(names)),
                    "user_account_control": uac,
                    "service_principals": spns,
                    "constrained_delegation_targets": constrained,
                    "resource_based_delegation": bool(resource_based),
                    "admin_count": admin_count[0] if admin_count else "0",
                    "flags": sorted(set(flags)),
                }
            )
        return {
            "kind": "ad_identities",
            "status": "ok",
            "summary": f"analyzed {len(identities)} directory identity object(s)",
            "payload": {"identities": identities},
        }

    packs: list[CapabilityPack] = [
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="osint-corroboration",
                domains=("osint", "source", "corroboration"),
                description="Source identity normalization and independent-source corroboration.",
                capabilities=(
                    _descriptor(
                        "osint.source.profile",
                        ("osint", "source"),
                        "Normalize an authorized source URL into stable provenance fields.",
                        scope_type="network",
                        input_schema={"target": {"type": "string", "required": True}},
                    ),
                    _descriptor(
                        "osint.source.correlate",
                        ("osint", "corroboration"),
                        "Group source claims and calculate independent-source corroboration confidence.",
                        scope_type="none",
                        input_schema={"claims": {"type": "array", "required": True}},
                    ),
                ),
            ),
            {},
            capability_handlers={
                "osint.source.profile": {
                    CapabilityProviderKind.PYTHON_RUNTIME: osint_source_profile
                },
                "osint.source.correlate": {
                    CapabilityProviderKind.PYTHON_RUNTIME: osint_source_correlate
                },
            },
        )
    ]

    pwn_capability = _descriptor(
        "pwn.process.session",
        ("pwn", "binary", "exploit"),
        "Start, exchange bytes with, receive from or close a task-scoped process.",
        scope_type="none",
        effect=EffectClass.EXTERNAL_SIDE_EFFECT,
        risk="medium",
        provider_chain=PROCESS_CHAIN,
        metadata={
            "implicit_session": True,
            "effect_policy": {
                "argument": "operation",
                "default_effect": "external_side_effect",
                "rules": [{"values": ["receive"], "effect_class": "read_only"}],
            },
        },
        input_schema={
            "operation": {"type": "string", "required": True},
            "argv": {"type": "array", "required": False},
            "cwd": {"type": "string", "required": False},
            "data": {"type": "string", "required": False},
            "encoding": {"type": "string", "required": False},
            "newline": {"type": "boolean", "required": False},
            "timeout": {"type": "number", "required": False},
        },
    )
    packs.append(CapabilityPack(
        CapabilityPackDefinition(
            pack_id="pwn-interactive",
            domains=("pwn", "binary", "exploit"),
            description="Task-scoped persistent byte process for pwn.",
            capabilities=(pwn_capability,),
        ),
        {},
        capability_handlers=(
            {"pwn.process.session": {process_provider: pwn_process_session}}
            if process_runner is not None and callable(
                getattr(process_runner, "open_process", None)
            )
            else {}
        ),
        cleanup=cleanup_process_sessions,
    ))

    packs.append(CapabilityPack(
        CapabilityPackDefinition(
            pack_id="adversarial-telemetry",
            domains=("adversarial", "telemetry", "detection"),
            description="Structured telemetry summarization for authorized adversarial simulations.",
            capabilities=(_descriptor(
                "adversarial.telemetry.jsonl",
                ("adversarial", "telemetry", "detection"),
                "Summarize generic JSONL, Suricata EVE and Zeek logs into provider/connector counts, detection alerts, network endpoints and notable events.",
                scope_type="none",
                input_schema={
                    "data": {"type": "string", "required": False},
                    "path": {"type": "string", "required": False},
                    "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": 100_000},
                },
            ),),
        ),
        {},
        capability_handlers={
            "adversarial.telemetry.jsonl": {
                CapabilityProviderKind.PYTHON_RUNTIME: adversarial_jsonl_analyze
            }
        },
    ))

    packs.append(CapabilityPack(
        CapabilityPackDefinition(
            pack_id="host-ad-deep",
            domains=("host", "active_directory", "ad", "identity"),
            description="Directory identity and delegation risk analysis.",
            capabilities=(_descriptor(
                "ad.identity.analyze",
                ("active_directory", "ad", "identity"),
                "Analyze LDAP-shaped identities for SPN, pre-auth, delegation, admin and password flags.",
                scope_type="none",
                input_schema={
                    "data": {"type": "string", "required": False},
                    "path": {"type": "string", "required": False},
                },
            ),),
        ),
        {},
        capability_handlers={
            "ad.identity.analyze": {
                CapabilityProviderKind.PYTHON_RUNTIME: ad_identity_analyze
            }
        },
    ))
    return tuple(packs)




