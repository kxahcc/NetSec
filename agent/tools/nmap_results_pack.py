from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import bounded_int, bounded_text, descriptor
from agent.tools.capability_packs import CapabilityPack
from agent.verification.evidence_artifact_support import (
    load_utf_text_input,
    parse_bounded_xml,
    redact_evidence_text,
)


NMAP_TEXT_LIMIT = 8 * 1024 * 1024
NMAP_HOST_LIMIT = 1000
PORTS_PER_HOST_LIMIT = 256
ADDRESSES_PER_HOST_LIMIT = 32
HOSTNAMES_PER_HOST_LIMIT = 64
OS_MATCHES_PER_HOST_LIMIT = 16
SCRIPTS_PER_PORT_LIMIT = 64
SCRIPT_OUTPUT_CHARS = 1024


def _xml_root_name(element: Any) -> str:
    return str(getattr(element, "tag", "")).rsplit("}", 1)[-1]


def _optional_int(value: Any) -> int | None:
    raw = bounded_text(value, 64)
    if not raw:
        return None
    try:
        return int(raw, 10)
    except ValueError:
        return None


def _optional_float(value: Any) -> float | None:
    raw = bounded_text(value, 64)
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        return None


def _port_row(port: Any) -> dict[str, Any] | None:
    port_id = _optional_int(port.get("portid"))
    if port_id is None or not 0 <= port_id <= 65535:
        return None
    state = port.find("state")
    state_row = {
        "state": bounded_text(state.get("state"), 64) if state is not None else "",
        "reason": bounded_text(state.get("reason"), 128) if state is not None else "",
        "reason_ttl": _optional_int(state.get("reason_ttl")) if state is not None else None,
    }
    service = port.find("service")
    service_row = {
        "name": bounded_text(service.get("name"), 128) if service is not None else "",
        "product": bounded_text(service.get("product"), 256) if service is not None else "",
        "version": bounded_text(service.get("version"), 256) if service is not None else "",
        "extrainfo": bounded_text(service.get("extrainfo"), 256) if service is not None else "",
        "tunnel": bounded_text(service.get("tunnel"), 64) if service is not None else "",
        "method": bounded_text(service.get("method"), 64) if service is not None else "",
        "confidence": _optional_int(service.get("conf")) if service is not None else None,
    }
    script_elements = port.findall("script")
    scripts: list[dict[str, Any]] = []
    scripts_truncated = len(script_elements) > SCRIPTS_PER_PORT_LIMIT
    for script in script_elements[:SCRIPTS_PER_PORT_LIMIT]:
        output = redact_evidence_text(script.get("output"), SCRIPT_OUTPUT_CHARS)
        scripts.append(
            {
                "id": bounded_text(script.get("id"), 256),
                "output": output,
                "truncated": len(str(script.get("output") or "")) > SCRIPT_OUTPUT_CHARS,
            }
        )
    return {
        "protocol": bounded_text(port.get("protocol"), 32).casefold(),
        "port": port_id,
        "state": state_row,
        "service": service_row,
        "scripts": scripts,
        "scripts_truncated": scripts_truncated,
    }


def _host_row(host: Any) -> tuple[dict[str, Any], dict[str, int], bool]:
    status = host.find("status")
    address_rows = [
        {
            "address": bounded_text(item.get("addr"), 128),
            "type": bounded_text(item.get("addrtype"), 64),
            "vendor": bounded_text(item.get("vendor"), 256),
        }
        for item in host.findall("address")[:ADDRESSES_PER_HOST_LIMIT]
    ]
    hostname_rows = [
        {
            "name": bounded_text(item.get("name"), 512),
            "type": bounded_text(item.get("type"), 64),
        }
        for item in host.findall("./hostnames/hostname")[:HOSTNAMES_PER_HOST_LIMIT]
    ]
    os_rows = [
        {
            "name": bounded_text(item.get("name"), 256),
            "accuracy": _optional_int(item.get("accuracy")),
        }
        for item in host.findall("./os/osmatch")[:OS_MATCHES_PER_HOST_LIMIT]
    ]
    port_elements = host.findall("./ports/port")
    ports: list[dict[str, Any]] = []
    source_open = 0
    invalid_ports = 0
    for element in port_elements:
        state = element.find("state")
        if state is not None and state.get("state") == "open":
            source_open += 1
        if len(ports) >= PORTS_PER_HOST_LIMIT:
            continue
        row = _port_row(element)
        if row is None:
            invalid_ports += 1
            continue
        ports.append(row)
    truncated = (
        len(port_elements) > PORTS_PER_HOST_LIMIT
        or len(host.findall("address")) > ADDRESSES_PER_HOST_LIMIT
        or len(host.findall("./hostnames/hostname")) > HOSTNAMES_PER_HOST_LIMIT
        or len(host.findall("./os/osmatch")) > OS_MATCHES_PER_HOST_LIMIT
        or any(item["scripts_truncated"] for item in ports)
    )
    row = {
        "status": {
            "state": bounded_text(status.get("state"), 64) if status is not None else "",
            "reason": bounded_text(status.get("reason"), 128) if status is not None else "",
        },
        "addresses": address_rows,
        "hostnames": hostname_rows,
        "ports": ports,
        "source_port_count": len(port_elements),
        "invalid_port_count": invalid_ports,
        "os_matches": os_rows,
        "truncated": truncated,
    }
    return row, {"ports": len(port_elements), "open_ports": source_open}, truncated


def inspect_nmap_xml(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    text, source = load_utf_text_input(
        arguments,
        workspace,
        max_bytes=NMAP_TEXT_LIMIT,
        label="nmap XML",
    )
    limit = bounded_int(
        arguments,
        "limit",
        default=256,
        minimum=1,
        maximum=NMAP_HOST_LIMIT,
    )
    root = parse_bounded_xml(text, "nmap XML")
    if _xml_root_name(root) != "nmaprun":
        raise CapabilityArgumentError("nmap XML root must be nmaprun")

    source_hosts = 0
    source_open_ports = 0
    hosts: list[dict[str, Any]] = []
    truncated = False
    for host in root.findall("host"):
        source_hosts += 1
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is not None and state.get("state") == "open":
                source_open_ports += 1
        if len(hosts) >= limit:
            truncated = True
            continue
        row, _, host_truncated = _host_row(host)
        hosts.append(row)
        truncated = truncated or host_truncated

    projected_ports = sum(len(item["ports"]) for item in hosts)
    source_ports = sum(
        len(host.findall("./ports/port")) for host in root.findall("host")
    )
    hosts_summary = root.find("./runstats/hosts")
    finished = root.find("./runstats/finished")
    payload = {
        "source": source,
        "scanner": bounded_text(root.get("scanner"), 128),
        "scanner_version": bounded_text(root.get("version"), 128),
        "xml_output_version": bounded_text(root.get("xmloutputversion"), 64),
        "source_host_count": source_hosts,
        "projected_host_count": len(hosts),
        "source_port_count": source_ports,
        "projected_port_count": projected_ports,
        "open_port_count": source_open_ports,
        "hosts": hosts,
        "runstats": {
            "hosts": {
                "up": _optional_int(hosts_summary.get("up")) if hosts_summary is not None else None,
                "down": _optional_int(hosts_summary.get("down")) if hosts_summary is not None else None,
                "total": _optional_int(hosts_summary.get("total")) if hosts_summary is not None else None,
            },
            "finished": (
                {
                    "time": _optional_int(finished.get("time")),
                    "elapsed": _optional_float(finished.get("elapsed")),
                    "exit": bounded_text(finished.get("exit"), 64),
                }
                if finished is not None
                else {}
            ),
        },
        "limits": {
            "hosts": limit,
            "ports_per_host": PORTS_PER_HOST_LIMIT,
            "script_output_chars": SCRIPT_OUTPUT_CHARS,
        },
        "truncated": truncated,
    }
    return {
        "kind": "recon_nmap_xml",
        "status": "ok",
        "summary": (
            f"Nmap {bounded_text(root.get('version'), 64) or 'XML'} records "
            f"{source_hosts} host(s), {source_open_ports} open port(s) and "
            f"{projected_ports} projected port row(s)"
        ),
        "payload": payload,
    }


def build_nmap_results_pack(workspace: Path) -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return inspect_nmap_xml(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="recon-results",
            domains=("recon", "network", "nmap", "scanner"),
            description="Bounded Nmap XML result normalization for hosts, services, ports and scripts.",
            capabilities=(
                descriptor(
                    "recon.nmap.xml.inspect",
                    ("recon", "network", "nmap", "scanner", "results"),
                    "Parse Nmap XML into bounded host, address, service, port, script and run-stat observations without vulnerability verdicts.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                        "limit": {
                            "type": "integer",
                            "required": False,
                            "minimum": 1,
                            "maximum": NMAP_HOST_LIMIT,
                        },
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "recon.nmap.xml.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: handler,
            },
        },
    )
