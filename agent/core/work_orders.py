from __future__ import annotations

import json
import re
from dataclasses import asdict
from typing import Any

from agent.core.run_state import (
    PRESENTATION_DEMO_PORTS,
    AttackWorkOrder,
    RunState,
    ServiceFinding,
    ToolObservation,
    VulnerabilityHypothesis,
    is_presentation_demo_profile,
)


DISCOVERY_WORK_ORDER_KINDS = {
    "broad_port_discovery",
    "service_fingerprint",
    "http_fingerprint",
    "hypothesis_synthesis",
    "hypothesis_validation",
}


def refresh_work_orders(state: RunState) -> None:
    """Rebuild the attack-chain work-order ledger from current evidence.

    Work orders are not a fixed exploit script. They are evidence gates that
    make discovered surfaces impossible to silently skip: an open port must be
    fingerprinted, HTTP-like ports must be probed as their own host:port, and
    versioned services should become explicit hypotheses before L3/L4 work.
    """

    previous = {order.id: order for order in state.work_orders}
    rebuilt: list[AttackWorkOrder] = []
    broad_order = _broad_port_discovery_order(state, previous.get(_broad_order_id(state)))
    if broad_order is not None:
        rebuilt.append(broad_order)
    for service in _open_services(state):
        rebuilt.append(_service_fingerprint_order(state, service, previous.get(_service_order_id(service))))
        if _service_looks_http(service):
            rebuilt.append(_http_fingerprint_order(state, service, previous.get(_http_order_id(service))))
        if _service_has_fingerprint(state, service):
            hypothesis = _hypothesis_order(state, service, previous.get(_hypothesis_order_id(service)))
            if hypothesis is not None:
                rebuilt.append(hypothesis)
    for hypothesis in _hypotheses_requiring_validation(state):
        rebuilt.append(
            _hypothesis_validation_order(
                state,
                hypothesis,
                previous.get(_hypothesis_validation_order_id(hypothesis)),
            )
        )
    state.work_orders = sorted(
        rebuilt,
        key=lambda order: (
            0 if order.status == "pending" else 1,
            -order.priority,
            order.target,
            order.port or 0,
            order.kind,
        ),
    )
    state.service_lifecycle = service_lifecycle_ledger(state, max_items=64)


def service_lifecycle_ledger(state: RunState, *, max_items: int = 12) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for service in _open_services(state)[:max_items]:
        http_status = _http_fingerprint_status(state, service) if _service_looks_http(service) else "not_http"
        rows.append(
            {
                "target": service.host,
                "port": service.port,
                "protocol": service.protocol,
                "service": service.service,
                "product": service.product,
                "version": service.version,
                "observed": True,
                "service_fingerprinted": _service_has_fingerprint(state, service),
                "http_fingerprinted": http_status == "satisfied" or http_status == "not_http",
                "http_fingerprint_status": http_status,
                "hypothesis_generated": _has_hypothesis_for_service(state, service),
                "validation_attempted": _has_validation_attempt_for_service(state, service),
                "l3_validated": _has_l3_for_service(state, service),
                "next_missing_stage": _next_missing_stage(state, service),
            }
        )
    return rows


def pending_discovery_work_orders(state: RunState, *, max_items: int = 8) -> list[AttackWorkOrder]:
    refresh_work_orders(state)
    return [
        order
        for order in state.work_orders
        if order.status == "pending" and order.kind in DISCOVERY_WORK_ORDER_KINDS
    ][:max_items]


def work_order_rows(state: RunState, *, max_items: int = 10) -> list[dict[str, Any]]:
    refresh_work_orders(state)
    return [asdict(order) for order in state.work_orders[:max_items]]


def discovery_work_orders_complete(state: RunState) -> bool:
    return not pending_discovery_work_orders(state, max_items=1)


def tool_satisfies_any_work_order(tool_id: str, arguments: dict[str, Any], orders: list[AttackWorkOrder]) -> bool:
    if not orders:
        return True
    return any(tool_satisfies_work_order(tool_id, arguments, order) for order in orders)


def tool_satisfies_work_order(tool_id: str, arguments: dict[str, Any], order: AttackWorkOrder) -> bool:
    if order.kind == "broad_port_discovery":
        if tool_id in {"rustscan_fast_ports", "fscan_intranet_enum", "masscan_fast_ports"}:
            return _arguments_cover_target(arguments, order.target)
        if tool_id == "nmap_scan":
            profile = str(arguments.get("scan_profile") or "").lower()
            return profile == "full_tcp" and _arguments_cover_target(arguments, order.target)
        if tool_id == "nmap_service_scan":
            return not arguments.get("ports") and _arguments_cover_target(arguments, order.target)
        return False
    if order.kind == "service_fingerprint":
        if tool_id not in {"nmap_scan", "nmap_service_scan"}:
            return False
        return _arguments_cover_target_port(arguments, order.target, order.port)
    if order.kind == "http_fingerprint":
        return _tool_satisfies_http_fingerprint_order(tool_id, arguments, order)
    if order.kind == "hypothesis_synthesis":
        # A control message can satisfy this, but tool calls cannot directly
        # write a model hypothesis except through normal control JSON.
        return tool_id in {"metasploit_module_search", "searchsploit_lookup", "nuclei_fingerprint", "nuclei_safe_templates"}
    if order.kind == "hypothesis_validation":
        return _tool_satisfies_hypothesis_validation_order(tool_id, arguments, order)
    return False


def _tool_satisfies_http_fingerprint_order(tool_id: str, arguments: dict[str, Any], order: AttackWorkOrder) -> bool:
    """Allow equivalent host:port diagnostics for HTTP fingerprint coverage.

    This gate is an attack-chain coverage guard, not the policy engine.  It
    should prevent skipping an observed HTTP-like service, but it should not
    force the model into exactly three adapters when a targeted nmap deep probe
    or raw banner grab is the better next evidence step.
    """

    if tool_id in {"curl_http_probe", "whatweb_fingerprint", "httpx_probe", "nmap_scan", "nmap_service_scan"}:
        return _arguments_cover_target_port(arguments, order.target, order.port)
    if tool_id in {"kali_bash_exec", "local_shell_command"}:
        text = json.dumps(arguments, ensure_ascii=False, sort_keys=True, default=str)
        return (
            _arguments_cover_target(arguments, order.target)
            and order.port is not None
            and _text_mentions_port(text, order.port)
            and _shell_arguments_look_like_http_fingerprint_probe(arguments)
        )
    return False


def _shell_arguments_look_like_http_fingerprint_probe(arguments: dict[str, Any]) -> bool:
    text = json.dumps(arguments, ensure_ascii=False, sort_keys=True, default=str).lower()
    diagnostic_tokens = (
        "curl",
        "wget",
        "httpx",
        "whatweb",
        "nmap",
        "nc ",
        "ncat",
        "netcat",
        "openssl s_client",
        "socket",
        "banner",
        "http/1.",
        "get /",
        "head /",
        "options /",
    )
    return any(token in text for token in diagnostic_tokens)


def _broad_port_discovery_order(state: RunState, existing: AttackWorkOrder | None) -> AttackWorkOrder | None:
    if state.intent.mode not in {"standard_verify", "rce_confirm", "crash_confirm", "full_lab"}:
        return None
    target = str(state.selected_target or state.intent.target or "").strip()
    if not target:
        return None
    satisfied = (
        _presentation_demo_broad_discovery_complete(state, target)
        if is_presentation_demo_profile(state.intent.presentation_profile)
        else _has_full_service_discovery_observation(state, target)
    )
    return _make_order(
        state,
        existing,
        id=_broad_order_id(state),
        kind="broad_port_discovery",
        target=target,
        port=None,
        protocol="tcp",
        service="all_tcp",
        stage="target_selected_to_broad_service_discovery",
        status="satisfied" if satisfied else "pending",
        priority=110,
        reason=(
            f"{target} has broad TCP port discovery evidence."
            if satisfied
            else (
                f"{target} still needs broad TCP port discovery before durable L3 branch selection. "
                "Use a full-port discovery tool, then let per-port service_fingerprint work orders drive version follow-up."
            )
        ),
        suggested_tools=["rustscan_fast_ports", "fscan_intranet_enum", "nmap_scan", "nmap_service_scan"],
        suggested_arguments=[
            {"tool_id": "rustscan_fast_ports", "arguments": {"target": target, "rate_limit": 4000}},
            {"tool_id": "fscan_intranet_enum", "arguments": {"target": target, "disable_bruteforce": True}},
            {"tool_id": "nmap_scan", "arguments": {"target": target, "scan_profile": "full_tcp"}},
            {"tool_id": "nmap_service_scan", "arguments": {"target": target, "service_detection": True}},
        ],
        evidence=_broad_discovery_evidence(state),
    )


def _presentation_demo_broad_discovery_complete(state: RunState, target: str) -> bool:
    demo_ports = set(PRESENTATION_DEMO_PORTS)
    seen_ports = {
        service.port
        for service in _open_services(state)
        if (not target or service.host == target) and service.port in demo_ports
    }
    return demo_ports.issubset(seen_ports)


def _service_fingerprint_order(
    state: RunState,
    service: ServiceFinding,
    existing: AttackWorkOrder | None,
) -> AttackWorkOrder:
    satisfied = _service_has_fingerprint(state, service)
    suggested_ports = _compact_ports_for_service_followup(state)
    return _make_order(
        state,
        existing,
        id=_service_order_id(service),
        kind="service_fingerprint",
        target=service.host,
        port=service.port,
        protocol=service.protocol,
        service=service.service,
        stage="open_to_service_fingerprinted",
        status="satisfied" if satisfied else "pending",
        priority=95 if _service_looks_http(service) else 80,
        reason=(
            f"{service.host}:{service.port}/{service.protocol} is open but lacks explicit service/version follow-up."
            if not satisfied
            else f"{service.host}:{service.port}/{service.protocol} has service fingerprint evidence."
        ),
        suggested_tools=["nmap_service_scan", "nmap_scan"],
        suggested_arguments=[
            {
                "tool_id": "nmap_service_scan",
                "arguments": {
                    "target": service.host,
                    "ports": ",".join(str(port) for port in suggested_ports) if suggested_ports else str(service.port),
                    "service_detection": True,
                    "default_scripts": False,
                },
            }
        ],
        evidence=[_service_evidence(service)],
    )


def _http_fingerprint_order(
    state: RunState,
    service: ServiceFinding,
    existing: AttackWorkOrder | None,
) -> AttackWorkOrder:
    status = _http_fingerprint_status(state, service)
    scheme = "https" if service.port in {443, 8443} or service.service.lower() == "https" else "http"
    url = f"{scheme}://{service.host}:{service.port}/" if service.port not in {80, 443} else f"{scheme}://{service.host}/"
    reason = f"{service.host}:{service.port} looks HTTP-like and needs explicit host:port HTTP probing."
    if status == "satisfied":
        reason = f"{service.host}:{service.port} has explicit application HTTP fingerprint evidence."
    elif status == "parked":
        reason = (
            f"{service.host}:{service.port} had repeated explicit HTTP probes without useful application fingerprint output. "
            "Parking this work order so it does not block other L3 branches; do not infer a Log4j/JNDI CVE without new positive evidence."
        )
    return _make_order(
        state,
        existing,
        id=_http_order_id(service),
        kind="http_fingerprint",
        target=service.host,
        port=service.port,
        protocol=service.protocol,
        service=service.service,
        stage="service_fingerprinted_to_http_fingerprinted",
        status=status,
        priority=100,
        reason=reason,
        suggested_tools=["curl_http_probe", "whatweb_fingerprint", "httpx_probe", "nmap_scan"],
        suggested_arguments=[
            {"tool_id": "curl_http_probe", "arguments": {"url": url, "method": "GET"}},
            {"tool_id": "whatweb_fingerprint", "arguments": {"url": url, "aggression": "stealthy"}},
            {
                "tool_id": "nmap_scan",
                "arguments": {
                    "target": service.host,
                    "ports": [str(service.port)],
                    "scan_profile": "service_version",
                    "extra_args": ["--version-all"],
                },
            },
        ],
        evidence=[_service_evidence(service)],
    )


def _hypothesis_order(
    state: RunState,
    service: ServiceFinding,
    existing: AttackWorkOrder | None,
) -> AttackWorkOrder | None:
    if not _service_has_reasoning_value(service):
        return None
    satisfied = _has_hypothesis_for_service(state, service)
    suggested_tools, suggested_arguments, reason_suffix = _hypothesis_suggestions_for_service(service)
    return _make_order(
        state,
        existing,
        id=_hypothesis_order_id(service),
        kind="hypothesis_synthesis",
        target=service.host,
        port=service.port,
        protocol=service.protocol,
        service=service.service,
        stage="fingerprinted_to_hypothesis",
        status="satisfied" if satisfied else "pending",
        priority=60,
        reason=(
            f"{service.host}:{service.port} has fingerprint evidence but no explicit vulnerability hypothesis yet.{reason_suffix}"
            if not satisfied
            else f"{service.host}:{service.port} is covered by a hypothesis."
        ),
        suggested_tools=suggested_tools,
        suggested_arguments=suggested_arguments,
        evidence=[_service_evidence(service)],
    )


def _hypotheses_requiring_validation(state: RunState) -> list[VulnerabilityHypothesis]:
    rows: list[VulnerabilityHypothesis] = []
    for hypothesis in state.hypotheses:
        if hypothesis.status in {"validated", "confirmed"}:
            continue
        if not hypothesis.cve:
            continue
        if not hypothesis.target:
            continue
        rows.append(hypothesis)
    return rows


def _hypothesis_suggestions_for_service(service: ServiceFinding) -> tuple[list[str], list[dict[str, Any]], str]:
    base_query = _service_query(service)
    tools = ["metasploit_module_search", "searchsploit_lookup", "nuclei_fingerprint"]
    args: list[dict[str, Any]] = [
        {
            "tool_id": "metasploit_module_search",
            "arguments": {"query": base_query, "limit": 10},
        }
    ]
    if _looks_like_logged_input_jndi_candidate(service):
        url = _service_url(service)
        tools = ["metasploit_module_search", "metasploit_module_options", "metasploit_module_run", "nuclei_safe_templates", "tool_inventory_query", *tools]
        args = [
            {
                "tool_id": "metasploit_module_search",
                "arguments": {"query": "log4shell CVE-2021-44228", "limit": 10},
            },
            {
                "tool_id": "metasploit_module_options",
                "arguments": {"module": "auxiliary/scanner/http/log4shell_scanner"},
            },
            {
                "tool_id": "metasploit_module_run",
                "arguments": {
                    "module": "auxiliary/scanner/http/log4shell_scanner",
                    "target": service.host,
                    "rport": service.port,
                    "run_action": "run",
                    "options": {"TARGETURI": "/"},
                },
            },
            {
                "tool_id": "nuclei_safe_templates",
                "arguments": {
                    "target": url,
                    "tags": ["log4j", "log4shell", "cve"],
                    "severity_allowlist": ["medium", "high", "critical"],
                },
            },
            {
                "tool_id": "tool_inventory_query",
                "arguments": {"scope": "jndi"},
            },
        ]
        return (
            list(dict.fromkeys(tools)),
            args,
            " Treat Java/logged-input evidence as a Log4j/JNDI-family L2 candidate. If stronger Log4j/JNDI/lab-marker evidence appears, surface it as a validation-ready L3 candidate; after operator focus selection, confirm the input sink and command path with a scanner or JNDI/OOB canary.",
        )
    if _looks_like_activemq_openwire_candidate(service):
        tools = [
            "metasploit_module_search",
            "metasploit_module_info",
            "metasploit_check",
            "metasploit_module_run",
            "tool_inventory_query",
            "python_probe_runner",
            "kali_bash_exec",
            *tools,
        ]
        args = [
            {
                "tool_id": "metasploit_module_search",
                "arguments": {"query": "ActiveMQ OpenWire CVE-2023-46604", "limit": 10},
            },
            {
                "tool_id": "metasploit_module_info",
                "arguments": {"module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604"},
            },
            {
                "tool_id": "metasploit_check",
                "arguments": {
                    "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
                    "target": service.host,
                    "rport": service.port,
                },
            },
            {
                "tool_id": "tool_inventory_query",
                "arguments": {"scope": "activemq openwire cve-2023-46604 oob proof"},
            },
        ]
        return (
            list(dict.fromkeys(tools)),
            args,
            " Treat ActiveMQ OpenWire/version evidence as a high-confidence CVE-2023-46604 L3/validation-ready candidate; after operator focus selection, confirm the channel with Metasploit check or an OOB command-proof playbook.",
        )
    return tools, args, ""


def _looks_like_logged_input_jndi_candidate(service: ServiceFinding) -> bool:
    text = " ".join([service.service, service.product, service.version, service.banner]).lower()
    if any(token in text for token in ("log4j", "log4shell", "jndi")):
        return True
    if any(token in text for token in ("jboss", "wildfly", "tomcat", "jetty", "spring", "struts", "servlet", "java")):
        return True
    return False


def _looks_like_activemq_openwire_candidate(service: ServiceFinding) -> bool:
    text = " ".join([service.service, service.product, service.version, service.banner]).lower()
    if service.port == 61616 and any(token in text for token in ("activemq", "openwire", "apachemq")):
        return True
    return "activemq" in text and "openwire" in text


def _service_url(service: ServiceFinding) -> str:
    scheme = "https" if service.port in {443, 8443} or str(service.service or "").lower() == "https" else "http"
    if service.port in {80, 443}:
        return f"{scheme}://{service.host}/"
    return f"{scheme}://{service.host}:{service.port}/"


def _validation_suggestions_for_hypothesis(
    hypothesis: VulnerabilityHypothesis,
    *,
    target: str,
    port: int | None,
    query: str,
) -> tuple[list[str], list[dict[str, Any]]]:
    cve = str(hypothesis.cve or "").upper()
    if cve == "CVE-2021-44228" or _hypothesis_mentions_log4j(hypothesis):
        url = _hypothesis_url(target, port)
        scanner_args: dict[str, Any] = {
            "module": "auxiliary/scanner/http/log4shell_scanner",
            "target": target,
            "run_action": "run",
            "options": {"TARGETURI": "/"},
        }
        if port:
            scanner_args["rport"] = port
        return (
            [
                "metasploit_module_options",
                "metasploit_module_run",
                "nuclei_safe_templates",
                "tool_inventory_query",
                "kali_bash_exec",
                "python_probe_runner",
            ],
            [
                {
                    "tool_id": "metasploit_module_options",
                    "arguments": {"module": "auxiliary/scanner/http/log4shell_scanner"},
                },
                {
                    "tool_id": "metasploit_module_run",
                    "arguments": scanner_args,
                },
                {
                    "tool_id": "nuclei_safe_templates",
                    "arguments": {
                        "target": url,
                        "tags": ["log4j", "log4shell", "cve"],
                        "severity_allowlist": ["medium", "high", "critical"],
                    },
                },
                {
                    "tool_id": "tool_inventory_query",
                    "arguments": {"scope": "jndi"},
                },
            ],
        )
    if cve == "CVE-2023-46604" or _hypothesis_mentions_activemq_openwire(hypothesis):
        module = "exploit/multi/misc/apache_activemq_rce_cve_2023_46604"
        check_args: dict[str, Any] = {
            "module": module,
            "target": target,
        }
        if port:
            check_args["rport"] = port
        return (
            [
                "metasploit_module_info",
                "metasploit_check",
                "metasploit_module_run",
                "tool_inventory_query",
                "python_probe_runner",
                "kali_bash_exec",
                "metasploit_session_list",
            ],
            [
                {"tool_id": "metasploit_module_info", "arguments": {"module": module}},
                {"tool_id": "metasploit_check", "arguments": check_args},
                {
                    "tool_id": "tool_inventory_query",
                    "arguments": {"scope": "activemq openwire cve-2023-46604 oob proof"},
                },
            ],
        )
    return (
        ["metasploit_module_search", "metasploit_module_run", "nuclei_safe_templates"],
        [
            {"tool_id": "metasploit_module_search", "arguments": {"query": query, "limit": 10}},
            {
                "tool_id": "nuclei_safe_templates",
                "arguments": {"target": target, "tags": [cve.lower()] if cve else []},
            },
        ],
    )


def _hypothesis_mentions_log4j(hypothesis: VulnerabilityHypothesis) -> bool:
    text = " ".join(
        [
            hypothesis.id,
            hypothesis.service,
            hypothesis.title,
            hypothesis.rationale,
            " ".join(hypothesis.evidence),
        ]
    ).lower()
    return any(token in text for token in ("log4j", "log4shell", "jndi"))


def _hypothesis_mentions_activemq_openwire(hypothesis: VulnerabilityHypothesis) -> bool:
    text = " ".join(
        [
            hypothesis.id,
            hypothesis.service,
            hypothesis.title,
            hypothesis.rationale,
            " ".join(hypothesis.evidence),
        ]
    ).lower()
    return "activemq" in text and ("openwire" in text or "61616" in text or "cve-2023-46604" in text)


def _hypothesis_url(target: str, port: int | None) -> str:
    if not target:
        return ""
    if port == 443:
        return f"https://{target}/"
    if port and port not in {80, 443}:
        return f"http://{target}:{port}/"
    return f"http://{target}/"


def _hypothesis_validation_order(
    state: RunState,
    hypothesis: VulnerabilityHypothesis,
    existing: AttackWorkOrder | None,
) -> AttackWorkOrder:
    target = _target_host(hypothesis.target) or state.selected_target or state.intent.target or ""
    port = _hypothesis_port(hypothesis)
    query = hypothesis.cve or hypothesis.title
    satisfied = _has_validation_attempt_for_hypothesis(state, hypothesis)
    suggested_tools, suggested_arguments = _validation_suggestions_for_hypothesis(hypothesis, target=target, port=port, query=query)
    return _make_order(
        state,
        existing,
        id=_hypothesis_validation_order_id(hypothesis),
        kind="hypothesis_validation",
        target=target,
        port=port,
        protocol="tcp",
        service=hypothesis.service,
        stage="hypothesis_to_validation_attempt",
        status="satisfied" if satisfied else "pending",
        priority=90,
        reason=(
            f"{hypothesis.service} {hypothesis.cve} has validation attempt evidence."
            if satisfied
            else (
                f"{hypothesis.service} {hypothesis.cve} is an explicit vulnerability hypothesis. Keep this as a selectable high-risk "
                "attack surface when evidence is strong; after operator focus selection, validate or rule it out with a matching scanner, check, PoC, or canary before channel/L4/L5 work."
            )
        ),
        suggested_tools=suggested_tools,
        suggested_arguments=suggested_arguments,
        evidence=[hypothesis.rationale[:240], *hypothesis.evidence[:3]],
    )


def _make_order(
    state: RunState,
    existing: AttackWorkOrder | None,
    **kwargs: Any,
) -> AttackWorkOrder:
    created_step = existing.created_step if existing else state.step_index
    return AttackWorkOrder(
        **kwargs,
        created_step=created_step,
        updated_step=state.step_index,
    )


def _open_services(state: RunState) -> list[ServiceFinding]:
    services = [service for service in state.services if service.state == "open"]
    if is_presentation_demo_profile(state.intent.presentation_profile):
        demo_ports = set(PRESENTATION_DEMO_PORTS)
        services = [service for service in services if service.port in demo_ports]
    return sorted(services, key=lambda service: (service.host, service.port, service.protocol))


def _service_order_id(service: ServiceFinding) -> str:
    return f"service-fingerprint:{service.host}:{service.protocol}:{service.port}"


def _broad_order_id(state: RunState) -> str:
    target = str(state.selected_target or state.intent.target or "target").strip() or "target"
    return f"broad-port-discovery:{target}:tcp"


def _http_order_id(service: ServiceFinding) -> str:
    return f"http-fingerprint:{service.host}:{service.protocol}:{service.port}"


def _hypothesis_order_id(service: ServiceFinding) -> str:
    return f"hypothesis:{service.host}:{service.protocol}:{service.port}"


def _hypothesis_validation_order_id(hypothesis: VulnerabilityHypothesis) -> str:
    target = _target_host(hypothesis.target) or "target"
    service = hypothesis.service or "service"
    cve = hypothesis.cve or hypothesis.id
    return f"hypothesis-validation:{target}:{service}:{cve}"


def _service_evidence(service: ServiceFinding) -> str:
    pieces = [
        f"{service.host}:{service.port}/{service.protocol}",
        service.service or "unknown",
        service.product,
        service.version,
        f"source={service.source}",
    ]
    return " ".join(part for part in pieces if part)


def _broad_discovery_evidence(state: RunState) -> list[str]:
    evidence: list[str] = []
    for observation in state.observations[-10:]:
        if observation.tool_id in {"nmap_scan", "nmap_service_scan", "rustscan_fast_ports", "fscan_intranet_enum", "masscan_fast_ports"}:
            evidence.append(f"{observation.tool_id} status={observation.status} args={observation.request_arguments}")
    return evidence[-4:]


def _service_looks_http(service: ServiceFinding) -> bool:
    text = " ".join([service.service, service.product, service.version, service.banner]).lower()
    return service.port in {80, 443, 8080, 8081, 8000, 8008, 8443, 8888, 9000} or any(
        token in text for token in ("http", "https", "www", "web", "jetty", "tomcat", "jboss", "servlet")
    )


def _service_has_fingerprint(state: RunState, service: ServiceFinding) -> bool:
    if str(service.source or "").startswith("nmap"):
        return True
    for observation in state.observations:
        if observation.tool_id not in {"nmap_scan", "nmap_service_scan"}:
            continue
        args = observation.request_arguments if isinstance(observation.request_arguments, dict) else {}
        if _arguments_cover_target_port(args, service.host, service.port):
            return True
    return False


def _has_http_fingerprint(state: RunState, service: ServiceFinding) -> bool:
    return _has_explicit_http_fingerprint(state, service) or _has_repeated_http_unresponsive_probe(state, service)


def _http_fingerprint_status(state: RunState, service: ServiceFinding) -> str:
    if _has_explicit_http_fingerprint(state, service):
        return "satisfied"
    if _has_repeated_http_unresponsive_probe(state, service):
        return "parked"
    return "pending"


def _has_explicit_http_fingerprint(state: RunState, service: ServiceFinding) -> bool:
    for observation in state.observations:
        if observation.tool_id not in {
            "curl_http_probe",
            "whatweb_fingerprint",
            "httpx_probe",
            "nmap_scan",
            "nmap_service_scan",
            "kali_bash_exec",
            "local_shell_command",
        }:
            continue
        args = observation.request_arguments if isinstance(observation.request_arguments, dict) else {}
        if observation.tool_id in {"kali_bash_exec", "local_shell_command"}:
            text_args = json.dumps(args, ensure_ascii=False, sort_keys=True, default=str)
            covers_port = _arguments_cover_target(args, service.host) and _text_mentions_port(text_args, service.port)
        else:
            covers_port = _arguments_cover_target_port(args, service.host, service.port)
        if covers_port and _observation_has_meaningful_http_fingerprint(observation, service):
            return True
        for finding in observation.parsed_findings:
            if _finding_mentions_target_port(finding, service.host, service.port) and _finding_has_meaningful_http_fingerprint(finding):
                return True
    return False


def _observation_has_meaningful_http_fingerprint(observation: ToolObservation, service: ServiceFinding) -> bool:
    if observation.tool_id == "curl_http_probe":
        return any(
            _finding_mentions_target_port(finding, service.host, service.port)
            and (
                str(finding.get("type") or "") == "target_command_result"
                or _finding_has_meaningful_http_fingerprint(finding)
            )
            for finding in observation.parsed_findings
        )
    if observation.tool_id in {"httpx_probe", "whatweb_fingerprint"}:
        return any(
            _finding_mentions_target_port(finding, service.host, service.port)
            and _finding_has_meaningful_http_fingerprint(finding)
            for finding in observation.parsed_findings
        )
    if observation.tool_id in {"nmap_scan", "nmap_service_scan"}:
        return any(
            _finding_mentions_target_port(finding, service.host, service.port)
            and _finding_has_meaningful_http_fingerprint(finding)
            for finding in observation.parsed_findings
        )
    if observation.tool_id in {"kali_bash_exec", "local_shell_command"}:
        text = json.dumps(
            {
                "summary": observation.summary,
                "findings": observation.parsed_findings,
            },
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        )
        return _http_text_has_meaningful_fingerprint_detail(text)
    return False


def _has_repeated_http_unresponsive_probe(state: RunState, service: ServiceFinding, *, minimum: int = 2) -> bool:
    """Treat repeated explicit HTTP probe timeouts as terminal coverage.

    This does not create a vulnerability hypothesis.  It only prevents a single
    unresponsive HTTP-like port from blocking all other L3 branches forever.
    """

    attempts = 0
    for observation in state.observations:
        if observation.tool_id not in {"curl_http_probe", "whatweb_fingerprint", "httpx_probe", "kali_bash_exec", "local_shell_command"}:
            continue
        args = observation.request_arguments if isinstance(observation.request_arguments, dict) else {}
        if observation.tool_id in {"kali_bash_exec", "local_shell_command"}:
            text_args = json.dumps(args, ensure_ascii=False, sort_keys=True, default=str)
            covers = _arguments_cover_target(args, service.host) and _text_mentions_port(text_args, service.port)
        else:
            covers = _arguments_cover_target_port(args, service.host, service.port)
        if not covers:
            continue
        text = json.dumps(
            {
                "status": observation.status,
                "summary": observation.summary,
                "failure_category": observation.failure_category,
                "findings": observation.parsed_findings,
                "packet": observation.observation_packet,
            },
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        ).lower()
        if any(
            token in text
            for token in (
                "timeout",
                "timed out",
                "readtimeout",
                "operation timed out",
                "connection timed out",
                "no parsed output row",
                "requested_http_probe_missing",
                "0 bytes received",
            )
        ):
            attempts += 1
        elif re.search(r"\bHTTP/\S+\s+\d{3}\b", text, re.IGNORECASE) and not _observation_has_meaningful_http_fingerprint(
            observation,
            service,
        ):
            attempts += 1
    return attempts >= minimum


def _finding_has_meaningful_http_fingerprint(finding: dict[str, Any]) -> bool:
    if not isinstance(finding, dict):
        return False
    if finding.get("body_preview"):
        return True
    if finding.get("title") or finding.get("product") or finding.get("webserver"):
        return True
    if finding.get("technologies") or finding.get("tech"):
        return True
    if str(finding.get("type") or "") == "http_response":
        headers = finding.get("headers") if isinstance(finding.get("headers"), dict) else {}
        if any(str(headers.get(key) or "").strip() for key in ("server", "content-type", "x-powered-by", "www-authenticate")):
            return True
    raw = str(finding.get("raw") or "")
    return _http_text_has_meaningful_fingerprint_detail(raw)


def _http_text_has_meaningful_fingerprint_detail(text: str) -> bool:
    lowered = str(text or "").lower()
    if any(
        token in lowered
        for token in (
            "server:",
            "content-type:",
            "x-powered-by:",
            "www-authenticate:",
            "<html",
            "<title",
            "jboss",
            "wildfly",
            "jetty",
            "tomcat",
            "servlet",
            "spring",
            "struts",
            "log4j",
            "log4shell",
            "jndi",
            "microsoft httpapi",
            "microsoft-iis",
            "iis httpd",
            "apache httpd",
            "nginx",
        )
    ):
        return True
    if re.search(r"\r?\n\r?\n\s*\S", str(text or "")) and "content-length: 0" not in lowered:
        return True
    return False


def _nmap_text_has_meaningful_http_detail(text: str) -> bool:
    lowered = str(text or "").lower()
    # A bare nmap label such as "8080/tcp open http-proxy" is only a service
    # guess.  Keep the HTTP fingerprint work order open until a probe yields
    # application/product detail or an actual HTTP response.
    return any(
        token in lowered
        for token in (
            "http/1.",
            "server:",
            "title:",
            "jboss",
            "wildfly",
            "jetty",
            "tomcat",
            "servlet",
            "spring",
            "struts",
            "log4j",
            "log4shell",
            "jndi",
            "microsoft httpapi",
            "microsoft iis",
            "iis httpd",
            "apache httpd",
            "nginx",
        )
    )


def _arguments_cover_target_port(arguments: dict[str, Any], target: str, port: int | None) -> bool:
    if port is None:
        return False
    text = json.dumps(arguments, ensure_ascii=False, sort_keys=True, default=str)
    if target and target not in text:
        return False
    ports_value = arguments.get("ports")
    if not ports_value:
        # A no-port nmap scan or a plain URL without explicit :80/:443 can
        # cover default HTTP(S) ports.
        if not any(key in arguments for key in ("url", "urls_or_hosts")):
            return True
        return _text_mentions_port(text, port)
    return _ports_value_contains(ports_value, port)


def _arguments_cover_target(arguments: dict[str, Any], target: str) -> bool:
    if not target:
        return True
    text = json.dumps(arguments, ensure_ascii=False, sort_keys=True, default=str)
    return target in text


def _has_full_service_discovery_observation(state: RunState, target: str) -> bool:
    for observation in state.observations:
        if observation.status not in {"success", "partial"}:
            continue
        args = observation.request_arguments if isinstance(observation.request_arguments, dict) else {}
        if target and not _arguments_cover_target(args, target):
            continue
        if observation.tool_id in {"rustscan_fast_ports", "fscan_intranet_enum", "masscan_fast_ports"}:
            return True
        if observation.tool_id == "nmap_scan":
            profile = str(args.get("scan_profile") or "").lower()
            ports = args.get("ports")
            if profile == "full_tcp" or (profile in {"service_version", "safe_scripts"} and not ports):
                return True
        if observation.tool_id == "nmap_service_scan" and not args.get("ports"):
            return True
    return False


def _ports_value_contains(value: Any, port: int) -> bool:
    if isinstance(value, int):
        return value == port
    if isinstance(value, (list, tuple, set)):
        return any(_ports_value_contains(item, port) for item in value)
    text = str(value)
    for chunk in re.split(r"\s*,\s*", text):
        if not chunk:
            continue
        if "-" in chunk:
            start_text, end_text = chunk.split("-", 1)
            try:
                start, end = int(start_text), int(end_text)
            except ValueError:
                continue
            if start <= port <= end:
                return True
            continue
        try:
            if int(chunk) == port:
                return True
        except ValueError:
            continue
    return False


def _finding_mentions_target_port(finding: dict[str, Any], target: str, port: int) -> bool:
    host = str(finding.get("host") or finding.get("target") or finding.get("matched_at") or "")
    if host and target and target not in host:
        return False
    if int(finding.get("port") or 0) == port:
        return True
    text = json.dumps(finding, ensure_ascii=False, sort_keys=True, default=str)
    return (not target or target in text) and _text_mentions_port(text, port)


def _text_mentions_port(text: str, port: int) -> bool:
    lowered = text.lower()
    if port == 80:
        return ":80" in lowered or "http://" in lowered and ":443" not in lowered
    if port == 443:
        return ":443" in lowered or "https://" in lowered
    if f":{port}" in lowered:
        return True
    return bool(
        re.search(rf"(?<!\d){port}(?!\d)", lowered)
        or re.search(rf"(?<!\d)(?:ports?\W*|[-/]\s*p\s*|[\s,=/]){port}(?!\d)", lowered)
    )


def _compact_ports_for_service_followup(state: RunState, *, limit: int = 48) -> list[int]:
    pending = []
    for service in _open_services(state):
        if not _service_has_fingerprint(state, service):
            pending.append(service.port)
    return sorted(set(pending))[:limit]


def _has_hypothesis_for_service(state: RunState, service: ServiceFinding) -> bool:
    service_tokens = _service_match_tokens(service)
    if _has_l2_judgement_for_service(state, service):
        return True
    for hypothesis in state.hypotheses:
        if hypothesis.target and not _target_matches_host(hypothesis.target, service.host):
            continue
        text = " ".join([hypothesis.id, hypothesis.service, hypothesis.title, hypothesis.rationale, " ".join(hypothesis.evidence)]).lower()
        if str(service.port) in text:
            return True
        if service_tokens and any(token in text for token in service_tokens):
            return True
    return False


def _has_l2_judgement_for_service(state: RunState, service: ServiceFinding) -> bool:
    service_tokens = _service_match_tokens(service)
    for judgement in getattr(state, "service_judgements", []):
        if judgement.target and not _target_matches_host(judgement.target, service.host):
            continue
        if judgement.port and judgement.port == service.port:
            return True
        text = " ".join([judgement.id, judgement.service, judgement.rationale, " ".join(judgement.evidence)]).lower()
        if str(service.port) in text:
            return True
        if service_tokens and any(token in text for token in service_tokens):
            return True
    return False


def _has_validation_attempt_for_service(state: RunState, service: ServiceFinding) -> bool:
    tokens = _service_match_tokens(service)
    for observation in state.observations:
        text = json.dumps(
            {
                "tool_id": observation.tool_id,
                "args": observation.request_arguments,
                "findings": observation.parsed_findings,
            },
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        ).lower()
        if str(service.port) in text or any(token in text for token in tokens):
            if any(
                marker in text
                for marker in (
                    "metasploit_check_result",
                    "validation_result",
                    "nuclei_result",
                    "access_check",
                    "vulnerable",
                    "validated",
                    "confirmed",
                )
            ):
                return True
    return False


def _has_validation_attempt_for_hypothesis(state: RunState, hypothesis: VulnerabilityHypothesis) -> bool:
    cve = str(hypothesis.cve or "").lower()
    port = _hypothesis_port(hypothesis)
    tokens = _hypothesis_match_tokens(hypothesis)
    for observation in state.observations:
        text = json.dumps(
            {
                "tool_id": observation.tool_id,
                "args": observation.request_arguments,
                "findings": observation.parsed_findings,
                "summary": observation.summary,
            },
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        ).lower()
        if cve and cve not in text and not (port and str(port) in text) and not any(token in text for token in tokens):
            continue
        if any(
            marker in text
            for marker in (
                "metasploit_check_result",
                "validation_result",
                "nuclei_result",
                "vulnerable",
                "validated",
                "not_vulnerable",
                "validated_negative",
                "confirmed",
            )
        ):
            return True
    return False


def _has_l3_for_service(state: RunState, service: ServiceFinding) -> bool:
    tokens = _service_match_tokens(service)
    for hypothesis in state.hypotheses:
        if hypothesis.status not in {"validation_evidence_seen", "validated", "confirmed"}:
            continue
        text = " ".join([hypothesis.id, hypothesis.service, hypothesis.title, hypothesis.rationale, " ".join(hypothesis.evidence)]).lower()
        if str(service.port) in text or any(token in text for token in tokens):
            return True
    return False


def _next_missing_stage(state: RunState, service: ServiceFinding) -> str:
    if not _service_has_fingerprint(state, service):
        return "service_fingerprint"
    if _service_looks_http(service) and not _has_http_fingerprint(state, service):
        return "http_fingerprint"
    if not _has_hypothesis_for_service(state, service):
        return "hypothesis_generated"
    if not _has_validation_attempt_for_service(state, service):
        return "validation_attempted"
    if not _has_l3_for_service(state, service):
        return "l3_validated"
    return ""


def _service_has_reasoning_value(service: ServiceFinding) -> bool:
    text = " ".join([service.service, service.product, service.version, service.banner]).lower()
    if _looks_like_logged_input_jndi_candidate(service) or _looks_like_activemq_openwire_candidate(service):
        return True
    return any(
        token in text
        for token in (
            "cve-",
            "vulnerable",
            "log4j",
            "log4shell",
            "jndi",
            "jboss",
            "wildfly",
            "tomcat",
            "spring",
            "struts",
            "java",
            "activemq openwire",
            "apachemq",
        )
    )


def _service_query(service: ServiceFinding) -> str:
    pieces = [service.product, service.service, service.version]
    query = " ".join(part for part in pieces if part).strip()
    return query or f"{service.port}/tcp {service.service or 'unknown'}"


def _service_match_tokens(service: ServiceFinding) -> list[str]:
    tokens = {
        str(service.port),
        service.service.lower(),
        service.product.lower(),
    }
    for part in re.split(r"[^a-z0-9_.-]+", f"{service.service} {service.product} {service.version}".lower()):
        if len(part) >= 4:
            tokens.add(part)
    return [token for token in tokens if token]


def _tool_satisfies_hypothesis_validation_order(
    tool_id: str,
    arguments: dict[str, Any],
    order: AttackWorkOrder,
) -> bool:
    if tool_id not in {
        "metasploit_module_search",
        "metasploit_module_info",
        "metasploit_module_options",
        "metasploit_check",
        "metasploit_module_run",
        "nuclei_safe_templates",
        "nuclei_fingerprint",
        "searchsploit_lookup",
        "python_probe_runner",
        "kali_bash_exec",
        "curl_http_probe",
        "httpx_probe",
    }:
        return False
    if _tool_module_matches_order(tool_id, arguments, order):
        return True
    if order.port and _arguments_cover_target_port(arguments, order.target, order.port):
        return True
    text = json.dumps(arguments, ensure_ascii=False, sort_keys=True, default=str).lower()
    return any(token and token in text for token in _order_match_tokens(order))


def _tool_module_matches_order(tool_id: str, arguments: dict[str, Any], order: AttackWorkOrder) -> bool:
    text = json.dumps(arguments, ensure_ascii=False, sort_keys=True, default=str).lower()
    order_text = " ".join([order.id, order.service, order.reason, " ".join(order.evidence)]).lower()
    if "cve-2023-46604" in order_text or "activemq" in order_text:
        return "activemq" in text and ("46604" in text or "openwire" in text or "61616" in text)
    if "cve-2021-44228" in order_text or "log4" in order_text or "jndi" in order_text:
        return any(token in text for token in ("log4shell", "log4j", "jndi", "cve-2021-44228", "44228"))
    return False


def _order_match_tokens(order: AttackWorkOrder) -> list[str]:
    text = " ".join([order.id, order.service, order.reason, " ".join(order.evidence)]).lower()
    tokens = set()
    cve_match = re.search(r"cve-\d{4}-\d+", text)
    if cve_match:
        tokens.add(cve_match.group(0))
    for part in re.split(r"[^a-z0-9_.-]+", text):
        if len(part) >= 4:
            tokens.add(part)
    return [token for token in tokens if token]


def _hypothesis_port(hypothesis: VulnerabilityHypothesis) -> int | None:
    match = re.search(r"\b(\d{1,5})\b", " ".join([hypothesis.service, hypothesis.target, hypothesis.title]))
    if not match:
        return None
    port = int(match.group(1))
    return port if 0 < port <= 65535 else None


def _hypothesis_match_tokens(hypothesis: VulnerabilityHypothesis) -> list[str]:
    tokens = {str(_hypothesis_port(hypothesis) or ""), str(hypothesis.cve or "").lower()}
    text = " ".join([hypothesis.id, hypothesis.service, hypothesis.title, hypothesis.rationale, " ".join(hypothesis.evidence)]).lower()
    for part in re.split(r"[^a-z0-9_.-]+", text):
        if len(part) >= 4:
            tokens.add(part)
    return [token for token in tokens if token]


def _target_host(target: str | None) -> str:
    text = str(target or "").strip()
    if not text:
        return ""
    url_match = re.match(r"^[a-z][a-z0-9+.-]*://([^/:?#]+)", text, re.IGNORECASE)
    if url_match:
        return url_match.group(1)
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}$", text):
        return text.rsplit(":", 1)[0]
    bracket_match = re.match(r"^\[([^\]]+)\]:(\d{1,5})$", text)
    if bracket_match:
        return bracket_match.group(1)
    return text


def _target_matches_host(target: str | None, host: str) -> bool:
    if not target or not host:
        return True
    return _target_host(target).lower() == str(host).strip().lower()
