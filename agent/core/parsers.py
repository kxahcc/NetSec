from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

from agent.core.common import safe_int
from agent.core.parser_registry import get_parser
from agent.core.run_state import ServiceFinding, TargetCandidate


_NMAP_SERVICE_RE = re.compile(
    r"^(?P<port>\d+)\/(?P<proto>\w+)\s+"
    r"(?P<state>\S+)\s+"
    r"(?P<service>\S+)"
    r"(?:\s+(?P<version>.*))?$"
)


def parse_tool_output(tool_id: str, stdout: str, stderr: str = "", parser_name: str | None = None) -> list[dict[str, Any]]:
    plugin_parser = get_parser(parser_name)
    if plugin_parser is not None:
        return plugin_parser(stdout, stderr)
    parser_alias = str(parser_name or "").strip()
    if parser_alias in {"generic_command_summary", "generic_probe"}:
        return parse_generic_probe(stdout, stderr, source=tool_id)
    if parser_alias == "kali_bash_parser" and tool_id != "kali_bash_exec":
        return parse_kali_bash(stdout, stderr)
    if not stdout.strip() and not stderr.strip():
        if tool_id == "httpx_probe":
            return [{"type": "httpx_probe", "status": "empty", "raw": ""}]
        return []
    if tool_id in {"nmap_service_scan", "nmap_host_discovery", "nmap_scan", "nmap_ping_sweep"}:
        xml_findings = parse_nmap_xml(stdout)
        if xml_findings:
            return xml_findings
        return [item_to_dict(item) for item in parse_nmap_text(stdout)]
    if tool_id in {"arp_scan_discovery", "fping_sweep"}:
        return parse_host_discovery(stdout, stderr, source=tool_id)
    if tool_id == "rustscan_fast_ports":
        return parse_rustscan(stdout, stderr)
    if tool_id == "fscan_intranet_enum":
        return parse_fscan(stdout, stderr)
    if tool_id == "masscan_fast_ports":
        return parse_masscan(stdout, stderr)
    if tool_id == "curl_http_probe":
        findings = parse_curl_headers(stdout)
        proof = _http_proof_response(stdout)
        if proof:
            findings.append(proof)
        return findings
    if tool_id == "whatweb_fingerprint":
        return parse_whatweb(stdout)
    if tool_id == "httpx_probe":
        return parse_httpx(stdout)
    if tool_id in {"subfinder_passive", "amass_passive"}:
        return parse_passive_discovery_jsonl(stdout, source=tool_id)
    if tool_id == "smbclient_enum":
        return parse_smbclient(stdout, stderr)
    if tool_id == "enum4linux_ng":
        return parse_enum4linux(stdout, stderr)
    if tool_id == "netexec_protocol_enum":
        return parse_netexec(stdout, stderr)
    if tool_id == "nikto_web_scan":
        return parse_nikto(stdout, stderr)
    if tool_id == "ffuf_content_discovery":
        return parse_ffuf(stdout, stderr)
    if tool_id == "gobuster_content_discovery":
        return parse_gobuster(stdout, stderr)
    if tool_id == "searchsploit_lookup":
        return parse_searchsploit(stdout)
    if tool_id == "skill_search":
        return parse_skill_search(stdout)
    if tool_id == "skill_load":
        return parse_skill_load(stdout)
    if tool_id == "skill_unload":
        return parse_skill_unload(stdout)
    if tool_id in {"skill_suggest", "skill_chain"}:
        return parse_skill_recommendations(stdout, source=tool_id)
    if tool_id == "knowledge_search":
        return parse_knowledge_search(stdout)
    if tool_id in {"tool_inventory_query", "tool_registration_propose", "tool_registration_enable"}:
        return parse_tool_registry(stdout, stderr, source=tool_id)
    if tool_id == "credential_candidate_query":
        return parse_credential_candidates(stdout, stderr)
    if tool_id in {"local_shell_command", "kali_bash_exec"}:
        findings = parse_local_tool(stdout, stderr, source=tool_id)
        text = _kali_bash_inner_text(stdout, stderr) if tool_id == "kali_bash_exec" else "\n".join(part for part in (stdout, stderr) if part)
        if tool_id == "kali_bash_exec":
            findings.extend(parse_kali_bash(stdout, stderr))
        else:
            validation = _protocol_validation_result(text, source=tool_id)
            if validation:
                findings.append(validation)
            command_proof = _kali_command_proof(text)
            if command_proof:
                command_proof["source"] = tool_id
                findings.append(command_proof)
            proof_loop = _proof_loop_observation(text, source=tool_id)
            if proof_loop:
                findings.append(proof_loop)
        if re.search(r"(?im)^(SMB|WINRM|RDP|SSH|FTP)\s+\d+\.\d+\.\d+\.\d+\s+\d+\s+", text):
            findings.extend(parse_netexec(text, ""))
        if "evil-winrm" in text.lower():
            findings.extend(parse_access_check("evil_winrm_connect_check", text, ""))
        if _looks_like_target_side_command_output(text):
            findings.extend(parse_target_shell_command(text, ""))
        return findings
    if tool_id in {"kali_bash_status", "kali_bash_kill"}:
        return parse_kali_bash(stdout, stderr)
    if tool_id in {"local_file_read", "local_file_list", "local_file_write_artifact"}:
        return parse_local_tool(stdout, stderr, source=tool_id)
    if tool_id == "target_shell_command":
        findings = parse_target_shell_command(stdout, stderr)
        command_proof = _kali_command_proof("\n".join(part for part in (stdout, stderr) if part))
        if command_proof:
            findings.append(command_proof)
        return findings
    if tool_id == "sqlmap_safe_probe":
        return parse_sqlmap(stdout, stderr, source=tool_id)
    if tool_id in {"nuclei_fingerprint", "nuclei_safe_templates"}:
        return parse_nuclei(stdout)
    if tool_id == "metasploit_module_search":
        return parse_metasploit_search(stdout)
    if tool_id in {"metasploit_module_info", "metasploit_module_options"}:
        return parse_metasploit_info(stdout)
    if tool_id == "metasploit_check":
        return parse_metasploit_check(stdout, stderr)
    if tool_id == "metasploit_module_run":
        session_findings = parse_metasploit_exploit(stdout, stderr)
        if any(
            item.get("status") == "opened"
            or item.get("type") in {"metasploit_payload_delivery", "metasploit_command_proof_pending"}
            for item in session_findings
        ):
            return session_findings
        return parse_metasploit_check(stdout, stderr)
    if tool_id in {"metasploit_exploit", "metasploit_session_list", "metasploit_session_action"}:
        return parse_metasploit_exploit(stdout, stderr)
    if tool_id == "metasploit_workspace_state":
        return parse_metasploit_workspace(stdout, stderr)
    if tool_id == "metasploit_console_rpc":
        return parse_generic_probe(stdout, stderr, source=tool_id)
    if tool_id == "python_probe_runner":
        findings = parse_generic_probe(stdout, stderr, source=tool_id)
        text = "\n".join(part for part in (stdout, stderr) if part)
        http_response_proof = _http_proof_response(text)
        if http_response_proof:
            http_response_proof["source"] = "python_probe_runner"
            findings.append(http_response_proof)
        return findings
    if tool_id == "activemq_openwire_command_probe":
        return parse_activemq_openwire_command_probe(stdout, stderr)
    if tool_id in {"xfreerdp_connect_check", "evil_winrm_connect_check", "hydra_configured_credential_check"}:
        return parse_access_check(tool_id, stdout, stderr)
    if tool_id in {
        "feroxbuster_content_discovery",
        "sqlmap_safe_probe",
        "wpscan_fingerprint",
        "john_offline_audit",
        "hashcat_offline_audit",
        "msfrpcd_status_check",
    }:
        return parse_generic_probe(stdout, stderr, source=tool_id)
    return []


def parse_sqlmap(stdout: str, stderr: str = "", *, source: str = "sqlmap_safe_probe") -> list[dict[str, Any]]:
    """Extract the decision-relevant SQLmap verdict, not its banner.

    SQLmap places confirmed injection points well after its ASCII banner.  A
    generic line parser made the compact tool envelope lead with the banner, so
    an agent could finalize before reading the full artifact and honestly report
    "only a banner" even when SQLmap had already confirmed several techniques.
    """

    text = "\n".join(part for part in (stdout, stderr) if part)
    dbms_match = re.search(r"back-end DBMS(?::| is)\s*(.+)", text)
    parameter_match = re.search(r"Parameter:\s*([^\s(]+)\s*\((GET|POST|PUT|COOKIE)\)", text)
    block_match = re.search(
        r"(?:sqlmap (?:resumed|identified) the following injection point\(s\).*?---)(.*?)(?:---|do you want to exploit)",
        text,
        re.DOTALL,
    )
    techniques: list[str] = []
    titles: list[str] = []
    payloads: list[str] = []
    if block_match:
        block = block_match.group(1)
        techniques = [
            item.strip()
            for item in re.findall(r"^\s*Type:\s*(.+)$", block, re.MULTILINE)
        ]
        titles = [
            item.strip()
            for item in re.findall(r"^\s*Title:\s*(.+)$", block, re.MULTILINE)
        ]
        payloads = [
            item.strip()
            for item in re.findall(r"^\s*Payload:\s*(.+)$", block, re.MULTILINE)
        ]
    confirmed = bool(techniques)
    finding: dict[str, Any] = {
        "type": "sql_injection_validation",
        "source": source,
        "status": "confirmed" if confirmed else "not_confirmed",
        "parameter": parameter_match.group(1) if parameter_match else "",
        "method": parameter_match.group(2) if parameter_match else "",
        "techniques": techniques,
        "titles": titles,
        "payloads": payloads[:8],
        "dbms": dbms_match.group(1).strip() if dbms_match else "",
        "evidence_shape": "differential" if confirmed else "other:no_injection_point",
        "summary": (
            f"SQLmap confirmed {len(techniques)} injection technique(s)"
            + (f" on parameter {parameter_match.group(1)}" if parameter_match else "")
            + (f" ({dbms_match.group(1).strip()})" if dbms_match else "")
            if confirmed
            else "SQLmap did not report an injection point"
        ),
    }
    return [finding]


def parse_nmap_text(text: str) -> list[ServiceFinding | TargetCandidate]:
    findings: list[ServiceFinding | TargetCandidate] = []
    current_host = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("Nmap scan report for "):
            current_host = _last_token(line.removeprefix("Nmap scan report for "))
            continue
        if line.startswith("Host is up") and current_host:
            findings.append(TargetCandidate(host=current_host, score=10, reasons=["Host is up"]))
            continue
        match = _NMAP_SERVICE_RE.match(line)
        if not match or not current_host:
            continue
        port = int(match.group("port"))
        state = match.group("state")
        service = match.group("service")
        version_text = (match.group("version") or "").strip()
        product, version = split_product_version(version_text)
        findings.append(
            ServiceFinding(
                host=current_host,
                port=port,
                protocol=match.group("proto"),
                state=state,
                service=service,
                product=product,
                version=version,
                banner=version_text,
                source="nmap",
                confidence=0.85 if state == "open" else 0.55,
            )
        )
    return findings


def parse_nmap_xml(text: str) -> list[dict[str, Any]]:
    stripped = text.strip()
    if not stripped.startswith("<"):
        return []
    try:
        root = ET.fromstring(stripped)
    except ET.ParseError:
        return []
    if root.tag != "nmaprun":
        return []

    findings: list[dict[str, Any]] = []
    for host_node in root.findall("host"):
        host = _nmap_host_address(host_node)
        if not host:
            continue
        status_node = host_node.find("status")
        if status_node is not None and status_node.attrib.get("state") == "up":
            findings.append(
                {
                    "type": "target_candidate",
                    "host": host,
                    "score": 10,
                    "reasons": ["Nmap XML host is up"],
                    "open_ports": [],
                    "services": [],
                    "confirmed": False,
                }
            )
        for port_node in host_node.findall("./ports/port"):
            state_node = port_node.find("state")
            service_node = port_node.find("service")
            port = int(port_node.attrib.get("portid", "0") or 0)
            proto = port_node.attrib.get("protocol", "tcp")
            state = state_node.attrib.get("state", "unknown") if state_node is not None else "unknown"
            service = service_node.attrib.get("name", "") if service_node is not None else ""
            product = service_node.attrib.get("product", "") if service_node is not None else ""
            version = service_node.attrib.get("version", "") if service_node is not None else ""
            extrainfo = service_node.attrib.get("extrainfo", "") if service_node is not None else ""
            banner = " ".join(part for part in (product, version, extrainfo) if part).strip()
            findings.append(
                {
                    "type": "service",
                    "host": host,
                    "port": port,
                    "protocol": proto,
                    "state": state,
                    "service": service,
                    "product": product,
                    "version": version,
                    "banner": banner,
                    "source": "nmap_xml",
                    "confidence": 0.9 if state == "open" else 0.6,
                }
            )
    return findings


def parse_rustscan(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    services: dict[tuple[str, int, str], dict[str, Any]] = {}
    candidates: dict[tuple[str, int], dict[str, Any]] = {}
    current_host = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        host_match = re.search(r"Nmap scan report for\s+(?P<host>\d+\.\d+\.\d+\.\d+)", stripped, re.IGNORECASE)
        if host_match:
            current_host = host_match.group("host")
            continue
        match = re.search(r"Open\s+(?:(?P<host>\d+\.\d+\.\d+\.\d+):)?(?P<port>\d+)", stripped, re.IGNORECASE)
        if match:
            host = match.group("host") or current_host or ""
            port = int(match.group("port"))
            _record_fast_service(
                services,
                candidates,
                host=host,
                port=port,
                protocol="tcp",
                service="unknown",
                banner=stripped,
                source="rustscan",
                confidence=0.65,
            )
            continue
        table_match = re.match(
            r"^(?P<port>\d+)\/(?P<proto>tcp|udp)\s+(?P<state>open)\s+(?P<service>\S+)(?:\s+(?P<rest>.*))?$",
            stripped,
            re.IGNORECASE,
        )
        if table_match:
            port = int(table_match.group("port"))
            proto = table_match.group("proto").lower()
            service = table_match.group("service").strip()
            _record_fast_service(
                services,
                candidates,
                host=current_host,
                port=port,
                protocol=proto,
                service=service,
                banner=stripped,
                source="rustscan_nmap_summary",
                confidence=0.75,
            )
    findings: list[dict[str, Any]] = []
    findings.extend(candidates.values())
    findings.extend(services.values())
    return findings


def parse_fscan(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    findings: list[dict[str, Any]] = []
    seen_services: set[tuple[str, int, str, str]] = set()
    seen_candidates: set[tuple[str, int]] = set()
    for item in _iter_fscan_records(text):
        for finding in _fscan_record_to_findings(item):
            key = _fscan_finding_key(finding)
            if key in seen_services:
                continue
            seen_services.add(key)
            findings.append(finding)
            host = str(finding.get("host") or "")
            port = int(finding.get("port") or 0) if str(finding.get("port") or "").isdigit() else 0
            if host and port and (host, port) not in seen_candidates:
                seen_candidates.add((host, port))
                findings.append(
                    {
                        "type": "target_candidate",
                        "host": host,
                        "open_ports": [port],
                        "services": [str(finding.get("service") or "unknown")],
                        "score": 10,
                        "reasons": [f"fscan observed {host}:{port}"],
                        "confirmed": False,
                    }
                )
    if findings:
        return findings
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parsed = _parse_fscan_text_line(stripped)
        if parsed:
            findings.extend(parsed)
    if not findings and text.strip():
        findings.append({"type": "llm_structured_extraction_candidate", "source": "fscan", "summary_preview": text.strip()[:1200]})
    return findings


def _iter_fscan_records(text: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    stripped = text.strip()
    if not stripped:
        return records
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError:
        payload = None
    if isinstance(payload, list):
        records.extend(item for item in payload if isinstance(item, dict))
    elif isinstance(payload, dict):
        if isinstance(payload.get("data"), list):
            records.extend(item for item in payload["data"] if isinstance(item, dict))
        else:
            records.append(payload)
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            records.append(item)
    return records


def _fscan_record_to_findings(item: dict[str, Any]) -> list[dict[str, Any]]:
    raw_target = str(item.get("target") or item.get("url") or item.get("addr") or item.get("host") or item.get("ip") or "")
    url = str(item.get("url") or "")
    parsed_url = urlparse(url if "://" in url else f"http://{url}") if url else None
    host = str(item.get("host") or item.get("ip") or "")
    if not host and parsed_url and parsed_url.hostname:
        host = parsed_url.hostname
    if not host:
        host_match = re.search(r"\b(?P<host>\d+\.\d+\.\d+\.\d+)\b", raw_target)
        host = host_match.group("host") if host_match else ""
    port_value = item.get("port") or item.get("rport")
    port = safe_int(port_value)
    if not port and parsed_url and parsed_url.port:
        port = parsed_url.port
    if not port:
        port_match = re.search(r":(?P<port>\d{1,5})(?:\D|$)", raw_target)
        port = safe_int(port_match.group("port")) if port_match else 0
    service = str(item.get("service") or item.get("protocol") or item.get("type") or item.get("module") or "").strip().lower() or "unknown"
    title = str(item.get("title") or item.get("web_title") or "")
    status_code = safe_int(item.get("status") or item.get("status_code") or item.get("code"))
    banner = str(item.get("banner") or item.get("info") or item.get("result") or item.get("message") or item.get("raw") or item)
    findings: list[dict[str, Any]] = []
    if host and port:
        finding: dict[str, Any] = {
            "type": "service",
            "host": host,
            "port": port,
            "protocol": "tcp",
            "state": "open",
            "service": service,
            "product": str(item.get("product") or item.get("name") or ""),
            "version": str(item.get("version") or ""),
            "banner": banner[:1000],
            "source": "fscan",
            "confidence": 0.65,
        }
        if url:
            finding["url"] = url
        if status_code:
            finding["status_code"] = status_code
        if title:
            finding["title"] = title
        findings.append(finding)
    vuln_text = " ".join(str(item.get(key) or "") for key in ("vuln", "poc", "vulnerability", "risk", "severity", "result", "info")).strip()
    if host and vuln_text and re.search(r"\b(?:cve-\d{4}-\d+|vuln|poc|unauthorized|weak|risk|漏洞)\b", vuln_text, re.IGNORECASE):
        findings.append(
            {
                "type": "vulnerability_candidate",
                "host": host,
                "port": port or None,
                "source": "fscan",
                "status": "candidate",
                "evidence_level": "candidate_signal",
                "summary": vuln_text[:1000],
                "notes": "fscan signal requires independent Evidence Judge validation before exploit/RCE conclusions.",
            }
        )
    return findings


def _parse_fscan_text_line(line: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    host_port = re.search(r"(?P<host>\d+\.\d+\.\d+\.\d+)\s*[:\s]\s*(?P<port>\d{1,5})", line)
    if host_port:
        host = host_port.group("host")
        port = int(host_port.group("port"))
        service_match = re.search(r"\b(?P<service>http|https|smb|ssh|rdp|winrm|mysql|mssql|postgresql?|redis|mongodb|ftp|msrpc)\b", line, re.IGNORECASE)
        service = service_match.group("service").lower() if service_match else "unknown"
        findings.append(
            {
                "type": "service",
                "host": host,
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "service": service,
                "product": "",
                "version": "",
                "banner": line[:1000],
                "source": "fscan",
                "confidence": 0.6,
            }
        )
        findings.append(
            {
                "type": "target_candidate",
                "host": host,
                "open_ports": [port],
                "services": [service],
                "score": 10,
                "reasons": [f"fscan observed {host}:{port}"],
                "confirmed": False,
            }
        )
    url_match = re.search(r"https?://[^\s\]\"']+", line, re.IGNORECASE)
    if url_match:
        url = url_match.group(0).rstrip(".,);]")
        parsed = urlparse(url)
        finding: dict[str, Any] = {"type": "web_fingerprint", "source": "fscan", "url": url, "raw": line[:1000]}
        if parsed.hostname:
            finding["host"] = parsed.hostname
        if parsed.port:
            finding["port"] = parsed.port
        findings.append(finding)
    if re.search(r"\b(?:cve-\d{4}-\d+|vuln|poc|unauthorized|weak|risk|漏洞)\b", line, re.IGNORECASE):
        vuln: dict[str, Any] = {
            "type": "vulnerability_candidate",
            "source": "fscan",
            "status": "candidate",
            "evidence_level": "candidate_signal",
            "summary": line[:1000],
            "notes": "fscan signal requires independent Evidence Judge validation before exploit/RCE conclusions.",
        }
        if host_port:
            vuln["host"] = host_port.group("host")
            vuln["port"] = int(host_port.group("port"))
        findings.append(vuln)
    return findings


def _fscan_finding_key(finding: dict[str, Any]) -> tuple[str, int, str, str]:
    return (
        str(finding.get("host") or ""),
        safe_int(finding.get("port")),
        str(finding.get("service") or ""),
        str(finding.get("type") or ""),
    )


def _record_fast_service(
    services: dict[tuple[str, int, str], dict[str, Any]],
    candidates: dict[tuple[str, int], dict[str, Any]],
    *,
    host: str,
    port: int,
    protocol: str,
    service: str,
    banner: str,
    source: str,
    confidence: float,
) -> None:
    if host:
        candidate_key = (host, port)
        existing = candidates.get(candidate_key)
        if existing:
            existing["services"] = sorted(set(existing["services"] + [service]))
            existing["reasons"] = sorted(set(existing["reasons"] + [f"rustscan open port {port}", f"{port}/{protocol} {service}"]))
        else:
            candidates[candidate_key] = {
                "type": "target_candidate",
                "host": host,
                "open_ports": [port],
                "services": [service],
                "score": 10,
                "reasons": [f"rustscan open port {port}", f"{port}/{protocol} {service}"],
                "confirmed": False,
            }
    key = (host, port, protocol)
    existing_service = services.get(key)
    if existing_service and existing_service.get("service") != "unknown":
        return
    services[key] = {
        "type": "service",
        "host": host,
        "port": port,
        "protocol": protocol,
        "state": "open",
        "service": service,
        "product": "",
        "version": "",
        "banner": banner,
        "source": source,
        "confidence": confidence,
    }


def parse_masscan(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    findings: list[dict[str, Any]] = []
    for line in text.splitlines():
        stripped = line.strip()
        match = re.search(
            r"Discovered\s+open\s+port\s+(?P<port>\d+)\/(?P<proto>\w+)\s+on\s+(?P<host>\d+\.\d+\.\d+\.\d+)",
            stripped,
            re.IGNORECASE,
        )
        if not match:
            continue
        port = int(match.group("port"))
        host = match.group("host")
        proto = match.group("proto")
        findings.append(
            {
                "type": "target_candidate",
                "host": host,
                "open_ports": [port],
                "services": ["unknown"],
                "score": 10,
                "reasons": [f"masscan open port {port}/{proto}"],
                "confirmed": False,
            }
        )
        findings.append(
            {
                "type": "service",
                "host": host,
                "port": port,
                "protocol": proto,
                "state": "open",
                "service": "unknown",
                "product": "",
                "version": "",
                "banner": stripped,
                "source": "masscan",
                "confidence": 0.6,
            }
        )
    return findings


def parse_host_discovery(stdout: str, stderr: str = "", *, source: str) -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        host = ""
        extra: dict[str, Any] = {}
        if source == "fping_sweep":
            match = re.search(r"(?P<host>\d+\.\d+\.\d+\.\d+)\s+is\s+alive", stripped, re.IGNORECASE)
            if match:
                host = match.group("host")
            elif re.match(r"^\d+\.\d+\.\d+\.\d+$", stripped.split()[0]):
                host = stripped.split()[0]
        elif source == "arp_scan_discovery":
            match = re.match(r"(?P<host>\d+\.\d+\.\d+\.\d+)\s+(?P<mac>[0-9a-f:.-]+)\s*(?P<vendor>.*)$", stripped, re.IGNORECASE)
            if match:
                host = match.group("host")
                extra = {"mac": match.group("mac"), "vendor": match.group("vendor").strip()}
        if not host or host in seen:
            continue
        seen.add(host)
        findings.append(
            {
                "type": "target_candidate",
                "host": host,
                "score": 10,
                "reasons": [f"{source} discovered host"],
                "open_ports": [],
                "services": [],
                "confirmed": False,
                **extra,
            }
        )
    return findings


def parse_curl_headers(text: str) -> list[dict[str, Any]]:
    lines = text.splitlines()
    status = ""
    headers: dict[str, str] = {}
    body_start = 0
    in_headers = False
    for index, line in enumerate(lines):
        if line.startswith("HTTP/"):
            status = line.strip()
            headers = {}
            body_start = 0
            in_headers = True
        elif ":" in line and status and in_headers:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
        elif not line.strip() and status and in_headers:
            body_start = index + 1
            in_headers = False
    result: dict[str, Any] = {"type": "http_response", "status": status, "headers": headers}
    if body_start:
        body = "\n".join(lines[body_start:]).strip()
        if body and _body_looks_textual(headers, body):
            result["body_preview"] = body[:800]
            forms = _extract_http_forms(body)
            if forms:
                # The Host model cannot recover input coverage from a truncated
                # body preview. Keep the form surface as a small structured
                # observation extracted from the complete response.
                result["forms"] = forms
    response_chain = _http_response_chain(lines)
    if len(response_chain) > 1:
        result["response_chain"] = response_chain
        if any(row.get("redirects_to_auth") for row in response_chain):
            result["auth_redirect_observed"] = True
    auth = headers.get("www-authenticate", "")
    if auth:
        scheme_match = re.match(r"\s*([A-Za-z][A-Za-z0-9_-]*)", auth)
        realm_match = re.search(r'realm="([^"]+)"', auth, re.IGNORECASE)
        if scheme_match:
            result["auth_scheme"] = scheme_match.group(1)
        if realm_match:
            result["auth_realm"] = realm_match.group(1)
    return [result] if status else []


class _HttpFormParser(HTMLParser):
    """Collect the small form inventory needed by the Host input frontier."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self._current: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {str(key).lower(): value or "" for key, value in attrs}
        if tag == "form":
            self._current = {
                "action": str(attributes.get("action") or ""),
                "method": str(attributes.get("method") or "GET").upper(),
                "fields": [],
            }
            self.forms.append(self._current)
            return
        if self._current is None or tag not in {
            "input",
            "button",
            "select",
            "textarea",
        }:
            return
        name = str(attributes.get("name") or "").strip()
        if not name:
            return
        field_type = (
            str(attributes.get("type") or ("submit" if tag == "button" else "text"))
            .strip()
            .lower()
        )
        fields = self._current["fields"]
        if isinstance(fields, list):
            fields.append(
                {
                    "name": name,
                    "type": field_type,
                    "required": "required" in attributes,
                    "value": str(attributes.get("value") or "")[:200],
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._current = None


def _extract_http_forms(body: str) -> list[dict[str, Any]]:
    if "<form" not in str(body or "").lower():
        return []
    parser = _HttpFormParser()
    try:
        parser.feed(str(body or ""))
    except Exception:  # noqa: BLE001 - malformed HTML is still an observation
        return []
    forms = [form for form in parser.forms if form.get("fields")][:24]
    submit_types = {"submit", "button", "image", "reset"}
    for form in forms:
        fields = form.get("fields")
        fields = fields if isinstance(fields, list) else []
        if fields and all(
            str(field.get("type") or "").lower() in submit_types
            for field in fields
            if isinstance(field, dict)
        ):
            for field in fields:
                if isinstance(field, dict):
                    field["type"] = "operation"
    return forms


def _http_response_chain(lines: list[str]) -> list[dict[str, Any]]:
    """Return status/location pairs without treating a followed login as content."""

    rows: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in lines:
        if line.startswith("HTTP/"):
            status_match = re.match(r"HTTP/\S+\s+(\d{3})", line)
            current = {
                "status": int(status_match.group(1)) if status_match else 0,
                "location": "",
            }
            rows.append(current)
            continue
        if current is None or ":" not in line:
            continue
        key, value = line.split(":", 1)
        if key.strip().lower() == "location":
            current["location"] = value.strip()
    for row in rows:
        location = str(row.get("location") or "")
        row["redirects_to_auth"] = bool(
            300 <= int(row.get("status") or 0) < 400
            and re.search(
                r"(?:^|/)(?:log-?in|sign-?in|auth|session)(?:[/?.?#]|$)",
                urlparse(urljoin("http://target.invalid/", location)).path,
                re.IGNORECASE,
            )
        )
    return rows


def _body_looks_textual(headers: dict[str, str], body: str) -> bool:
    content_type = headers.get("content-type", "").lower()
    if any(token in content_type for token in ("text/", "json", "xml", "html", "javascript", "x-www-form-urlencoded")):
        return True
    if len(body) > 1200:
        return False
    sample = body[:400]
    if "\x00" in sample:
        return False
    printable = sum(1 for char in sample if char.isprintable() or char in "\r\n\t")
    return bool(sample) and printable / max(1, len(sample)) > 0.92


def _http_proof_response(text: str) -> dict[str, Any] | None:
    if not text.strip():
        return None
    lowered = text.lower()
    if "404 not found" in lowered or "401 unauthorized" in lowered or "403 forbidden" in lowered:
        return None
    status_match = re.search(r"(?im)^http/\S+\s+(?P<code>2\d\d|3\d\d)\b", text)
    if not status_match:
        return None
    body = text.split("\r\n\r\n", 1)[-1] if "\r\n\r\n" in text else text.split("\n\n", 1)[-1]
    proof_kind = _http_proof_body_kind(body)
    if not proof_kind:
        return None
    return {
        "type": "target_command_result",
        "source": "curl_http_probe",
        "service": "http",
        "status": "command_executed",
        "credential_valid": True,
        "control_evidence": True,
        "impact_observed": _target_shell_impact(body),
        "command_evidence": {
            "execution_marker": "http_proof_response_seen",
            "http_status": status_match.group(0).strip(),
            "proof_kind": proof_kind,
            "raw_excerpt": body.strip()[:300],
        },
        "raw": text.strip()[:4000],
    }


def _http_proof_body_kind(body: str) -> str:
    stripped = body.strip()
    lower = stripped.lower()
    if re.search(r"(?im)^\s*(?:[a-z0-9_.-]+\\[a-z0-9$_.-]+|nt authority\\[a-z0-9 _.-]+|iis apppool\\[a-z0-9 _.-]+)\s*$", stripped):
        return "whoami_output"
    if re.search(r"(?im)^\s*(?:desktop|win)-[a-z0-9_.-]{2,63}\s*$", stripped):
        return "hostname_output"
    if re.search(r"(?im)^\s*(?:computername|hostname|whoami)\s*[:=]\s*[A-Za-z0-9_.\\ -]{2,120}\s*$", stripped):
        return "explicit_command_output"
    if any(token in lower for token in ("pwned", "proof:", "proof=", "marker:", "marker=", "command proof", "rce proof")):
        return "marker_file"
    return ""


def _attach_http_url_context(finding: dict[str, Any], command: str) -> dict[str, Any]:
    url = _first_http_url(command)
    if not url:
        return finding
    parsed = urlparse(url if "://" in url else f"http://{url}")
    finding.setdefault("url", url)
    if parsed.hostname:
        finding.setdefault("host", parsed.hostname)
    if parsed.path:
        finding.setdefault("path", parsed.path)
    return finding


def _first_http_url(text: str) -> str:
    match = re.search(r"https?://[^\s'\"<>]+", str(text or ""), re.IGNORECASE)
    return match.group(0).rstrip(".,);]") if match else ""


def attach_request_context(
    findings: list[dict[str, Any]],
    *,
    tool_id: str,
    arguments: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    if not findings:
        return findings
    args = arguments or {}
    if tool_id == "curl_http_probe":
        url = str(args.get("url") or "").strip()
        if url:
            parsed = urlparse(url if "://" in url else f"http://{url}")
            enriched: list[dict[str, Any]] = []
            for item in findings:
                clone = dict(item)
                clone.setdefault("url", url)
                clone.setdefault("scheme", parsed.scheme or "http")
                if parsed.hostname:
                    clone.setdefault("host", parsed.hostname)
                if parsed.port:
                    clone.setdefault("port", parsed.port)
                elif parsed.scheme == "http":
                    clone.setdefault("port", 80)
                elif parsed.scheme == "https":
                    clone.setdefault("port", 443)
                if parsed.path:
                    clone.setdefault("path", parsed.path)
                enriched.append(clone)
            return enriched
    if tool_id == "activemq_openwire_command_probe":
        target = str(args.get("rhost") or args.get("target") or "").strip()
        rport = args.get("rport") or 61616
        enriched = []
        for item in findings:
            clone = dict(item)
            if target:
                clone.setdefault("target", target)
                clone.setdefault("host", target)
            try:
                clone.setdefault("port", int(rport))
            except (TypeError, ValueError):
                pass
            clone.setdefault("service", f"tcp:{rport}")
            clone.setdefault("cve", "CVE-2023-46604")
            enriched.append(clone)
        return enriched
    if tool_id.startswith("metasploit"):
        return _attach_metasploit_request_context(findings, arguments=args)
    return findings


def _attach_metasploit_request_context(findings: list[dict[str, Any]], *, arguments: dict[str, Any]) -> list[dict[str, Any]]:
    module = str(arguments.get("module") or "").strip()
    target = str(arguments.get("target") or arguments.get("rhosts") or "").strip()
    rport = arguments.get("rport") or arguments.get("RPORT")
    payload = str(arguments.get("payload") or "").strip()
    cve = _cve_from_module_ref(module)
    enriched: list[dict[str, Any]] = []
    for item in findings:
        clone = dict(item)
        if module:
            clone.setdefault("module", module)
        if target:
            clone.setdefault("target", target)
            clone.setdefault("host", target)
        if rport:
            try:
                clone.setdefault("port", int(rport))
            except (TypeError, ValueError):
                clone.setdefault("port", str(rport))
            clone.setdefault("service", f"tcp:{rport}")
        if payload:
            clone.setdefault("payload", payload)
        if cve:
            clone.setdefault("cve", cve)
        enriched.append(clone)
    return enriched


def _cve_from_module_ref(module: str) -> str:
    match = re.search(r"cve[_-]?(\d{4})[_-]?(\d+)", module, re.IGNORECASE)
    return f"CVE-{match.group(1)}-{match.group(2)}" if match else ""


def parse_whatweb(text: str) -> list[dict[str, Any]]:
    findings = []
    for line in text.splitlines():
        if not line.strip():
            continue
        finding: dict[str, Any] = {"type": "web_fingerprint", "raw": line.strip()}
        status_match = re.search(r"\[(?P<code>\d{3})\s+(?P<text>[^\]]+)\]", line)
        if status_match:
            finding["status_code"] = int(status_match.group("code"))
            finding["status_text"] = status_match.group("text")
        techs = []
        for key, value in re.findall(r"([A-Za-z0-9._-]+)\[([^\]]+)\]", line):
            techs.append({"name": key, "value": value})
            if key.lower() in {"httpserver", "server"} and "product" not in finding:
                finding["product"] = value
            if key in {"Microsoft-IIS", "Jetty"} and "product" not in finding:
                finding["product"] = key
            if key == "IP":
                finding["host"] = value
        if techs:
            finding["technologies"] = techs
        if "Microsoft-IIS" in line and "Microsoft IIS" not in str(finding.get("product", "")):
            finding["product"] = "Microsoft IIS"
        findings.append(finding)
    return findings


def parse_httpx(text: str) -> list[dict[str, Any]]:
    findings = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                payload = {"raw": line}
            payload["type"] = "httpx_probe"
            if payload.get("status-code") and "status_code" not in payload:
                payload["status_code"] = payload.get("status-code")
            if payload.get("webserver") and "product" not in payload:
                payload["product"] = str(payload.get("webserver"))
            if payload.get("tech") and "technologies" not in payload:
                payload["technologies"] = payload.get("tech")
            if payload.get("url") and "matched_at" not in payload:
                payload["matched_at"] = str(payload.get("url"))
            findings.append(payload)
        else:
            findings.append({"type": "httpx_probe", "raw": line})
    return findings


def parse_passive_discovery_jsonl(text: str, *, source: str = "passive_discovery") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            payload = {"raw": line}
        if not isinstance(payload, dict):
            payload = {"raw": line}
        payload.setdefault("type", source)
        host = str(payload.get("host") or payload.get("name") or "").strip()
        if host:
            payload["host"] = host
            payload["domain"] = host
        findings.append(payload)
    return findings


def parse_smbclient(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = stdout + "\n" + stderr
    findings = []
    table_mode = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        lowered = stripped.lower()
        if "anonymous login successful" in lowered:
            findings.append({"type": "smb_enum", "raw": stripped, "anonymous_login": True})
            continue
        if lowered.startswith("sharename") and "type" in lowered:
            table_mode = True
            continue
        if table_mode and set(stripped) <= {"-", " "}:
            continue
        if table_mode:
            parts = [part.strip() for part in re.split(r"\s{2,}", stripped) if part.strip()]
            if len(parts) >= 2 and parts[0] not in {"Sharename", "Type"}:
                payload = {"type": "smb_enum", "raw": stripped, "share_name": parts[0], "share_type": parts[1]}
                if len(parts) >= 3:
                    payload["comment"] = parts[2]
                findings.append(payload)
                continue
        if "Disk" in stripped or "IPC" in stripped:
            findings.append({"type": "smb_enum", "raw": stripped})
    return findings


def parse_searchsploit(text: str) -> list[dict[str, Any]]:
    findings = []
    for line in text.splitlines():
        if "|" not in line or line.startswith("-"):
            continue
        title, path = [part.strip() for part in line.split("|", 1)]
        if title and path and "Exploit Title" not in title:
            findings.append({"type": "exploitdb_result", "title": title, "path": path})
    return findings


def parse_skill_search(text: str) -> list[dict[str, Any]]:
    if not text.strip():
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return [{"type": "skill_search_result", "raw": text.strip(), "results": []}]
    results = payload.get("results") if isinstance(payload, dict) else []
    if not isinstance(results, list):
        results = []
    return [
        {
            "type": "skill_search_result",
            "results": results[:20],
            "count": len(results),
            "top_skill": results[0].get("name") if results and isinstance(results[0], dict) else "",
        }
    ]


def parse_skill_load(text: str) -> list[dict[str, Any]]:
    if not text.strip():
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return [{"type": "skill_load_result", "raw": text.strip(), "loaded": False}]
    skill = payload.get("skill") if isinstance(payload, dict) else {}
    if not isinstance(skill, dict):
        skill = {}
    return [
        {
            "type": "skill_load_result",
            "loaded": bool(skill),
            "skill": skill,
            "name": str(skill.get("name") or ""),
            "source_run_id": str(skill.get("source_run_id") or ""),
        }
    ]


def parse_skill_unload(text: str) -> list[dict[str, Any]]:
    if not text.strip():
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return [{"type": "skill_unload_result", "raw": text.strip(), "unloaded": False}]
    return [
        {
            "type": "skill_unload_result",
            "unloaded": bool(payload.get("unloaded")) if isinstance(payload, dict) else False,
            "name": str(payload.get("name") or "") if isinstance(payload, dict) else "",
        }
    ]


def parse_skill_recommendations(text: str, *, source: str) -> list[dict[str, Any]]:
    if not text.strip():
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return [{"type": f"{source}_result", "raw": text.strip(), "results": []}]
    results = payload.get("results") if isinstance(payload, dict) else []
    if not isinstance(results, list):
        results = []
    return [
        {
            "type": f"{source}_result",
            "results": results[:20],
            "count": len(results),
            "top_skill": results[0].get("name") if results and isinstance(results[0], dict) else "",
        }
    ]


def parse_knowledge_search(text: str) -> list[dict[str, Any]]:
    if not text.strip():
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return [{"type": "knowledge_search_result", "raw": text.strip(), "results": []}]
    results = payload.get("results") if isinstance(payload, dict) else []
    if not isinstance(results, list):
        results = []
    top = results[0] if results and isinstance(results[0], dict) else {}
    return [
        {
            "type": "knowledge_search_result",
            "results": results[:20],
            "count": len(results),
            "top_source_id": str(top.get("source_id") or ""),
            "top_title": str(top.get("title") or ""),
            "top_trust_level": str(top.get("trust_level") or ""),
        }
    ]


def parse_tool_registry(stdout: str, stderr: str = "", *, source: str) -> list[dict[str, Any]]:
    text = stdout.strip() or stderr.strip()
    if not text:
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return [{"type": "tool_registry_result", "source": source, "raw": text[:4000]}]
    if not isinstance(payload, dict):
        return [{"type": "tool_registry_result", "source": source, "raw": text[:4000]}]
    payload.setdefault("type", "tool_registry_result")
    payload.setdefault("source", source)
    inventory = payload.get("inventory")
    if isinstance(inventory, dict):
        payload["known_tool_count"] = inventory.get("known_tool_count", 0)
        payload["available_count"] = inventory.get("available_count", 0)
        payload["registered_count"] = inventory.get("registered_count", 0)
    template = payload.get("template")
    if isinstance(template, dict) and template.get("id"):
        payload["tool_id"] = template.get("id")
    tool_spec = payload.get("tool_spec")
    if isinstance(tool_spec, dict) and tool_spec.get("id"):
        payload["tool_id"] = tool_spec.get("id")
    return [payload]


def parse_credential_candidates(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = stdout.strip() or stderr.strip()
    if not text:
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return [{"type": "credential_candidate_result", "raw": text[:4000], "candidate_count": 0, "candidates": []}]
    if not isinstance(payload, dict):
        return [{"type": "credential_candidate_result", "raw": text[:4000], "candidate_count": 0, "candidates": []}]
    payload.setdefault("type", "credential_candidate_result")
    candidates = payload.get("candidates")
    if isinstance(candidates, list):
        payload["candidate_count"] = int(payload.get("candidate_count") or len(candidates))
        payload["credential_ids"] = [
            str(item.get("credential_id") or "")
            for item in candidates[:20]
            if isinstance(item, dict) and item.get("credential_id")
        ]
    return [payload]


def parse_local_tool(stdout: str, stderr: str = "", *, source: str) -> list[dict[str, Any]]:
    text = stdout.strip() or stderr.strip()
    if not text:
        return []
    if text.startswith("{"):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            payload.setdefault("type", "local_tool_result")
            payload.setdefault("source", source)
            return [payload]
    return [
        {
            "type": "local_tool_result",
            "source": source,
            "raw": text[:4000],
            "line_count": len(text.splitlines()),
        }
    ]


def parse_nuclei(text: str) -> list[dict[str, Any]]:
    findings = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                payload = {"raw": line}
        else:
            payload = {"raw": line}
        payload["type"] = "nuclei_result"
        info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
        classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        cve = classification.get("cve-id") or classification.get("cve")
        if isinstance(cve, list) and cve:
            payload["cve"] = str(cve[0]).upper()
        elif cve:
            payload["cve"] = str(cve).upper()
        if info.get("severity"):
            payload["severity"] = str(info.get("severity"))
        if payload.get("template-id"):
            payload["template_id"] = str(payload.get("template-id"))
        if payload.get("matched-at"):
            payload["matched_at"] = str(payload.get("matched-at"))
        findings.append(payload)
    return findings


def parse_metasploit_search(text: str) -> list[dict[str, Any]]:
    json_findings = _parse_metasploit_search_json(text)
    if json_findings:
        return json_findings
    findings: list[dict[str, Any]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        stripped = re.sub(r"^\d+\s+", "", stripped)
        if not re.match(r"^(exploit|auxiliary|post|payload)/", stripped):
            continue
        parts = [part.strip() for part in re.split(r"\s{2,}", stripped) if part.strip()]
        if not parts:
            continue
        payload: dict[str, Any] = {"type": "metasploit_search_result", "module": parts[0], "raw": stripped}
        if len(parts) > 1:
            payload["detail_1"] = parts[1]
        if len(parts) > 2:
            payload["detail_2"] = parts[2]
        if len(parts) > 3:
            payload["detail_3"] = parts[3]
        if len(parts) > 4:
            payload["description"] = " ".join(parts[4:])
        cve = _find_cve(stripped)
        if cve:
            payload["cve"] = cve
        findings.append(payload)
    return findings


def _parse_metasploit_search_json(text: str) -> list[dict[str, Any]]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, dict):
        return []
    modules = payload.get("modules")
    if not isinstance(modules, list):
        return []
    findings: list[dict[str, Any]] = []
    for item in modules:
        if not isinstance(item, dict):
            continue
        module = str(item.get("name") or item.get("module") or item.get("fullname") or "").strip()
        if not module:
            continue
        finding: dict[str, Any] = {
            "type": "metasploit_search_result",
            "module": module,
            "rank": str(item.get("rank") or ""),
            "description": str(item.get("description") or "")[:500],
            "raw": json.dumps(item, ensure_ascii=False, sort_keys=True),
        }
        cve = _find_cve(finding["raw"])
        if cve:
            finding["cve"] = cve
        if item.get("check") is not None:
            finding["check_supported"] = bool(item.get("check"))
        findings.append(finding)
    return findings


def parse_metasploit_info(text: str) -> list[dict[str, Any]]:
    json_info = _parse_metasploit_info_json(text)
    if json_info:
        return json_info
    info: dict[str, Any] = {"type": "metasploit_module_info"}
    references: list[str] = []
    pending_key = ""
    in_description = False
    description_lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if pending_key and ":" not in line:
            _set_metasploit_info_field(info, pending_key, line)
            pending_key = ""
            continue
        module_match = re.match(r"^(exploit|auxiliary|post|payload)\/\S+", line, re.IGNORECASE)
        if module_match and "module" not in info:
            info["module"] = line
            continue
        key_match = re.match(r"^(?P<key>[A-Za-z][A-Za-z ]+):\s*(?P<value>.*)$", line)
        if key_match:
            key = key_match.group("key").strip().lower()
            value = key_match.group("value").strip()
            in_description = key == "description"
            if key == "references":
                in_description = False
                continue
            if key in {"name", "module", "rank", "check supported", "disclosure date", "disclosed", "description"}:
                if value:
                    _set_metasploit_info_field(info, key, value)
                    pending_key = ""
                else:
                    pending_key = key
                if key == "description" and value:
                    description_lines.append(value)
                continue
        if in_description and not re.match(r"^[A-Za-z][A-Za-z ]+:", line):
            description_lines.append(line)
            continue
        if re.match(r"^(CVE|URL|BID|EDB|MSB):", line):
            references.append(line)
            if "CVE:" in line and "cve" not in info:
                cve_match = re.search(r"CVE-\d{4}-\d+", line, re.IGNORECASE)
                if cve_match:
                    info["cve"] = cve_match.group(0).upper()
    if references:
        info["references"] = references
    if description_lines and not info.get("description"):
        info["description"] = " ".join(description_lines).strip()
    if len(info) > 1:
        info.setdefault("target_compatible_payloads", [])
        info.setdefault("payload_catalog_status", "unavailable_or_empty")
    return [info] if len(info) > 1 else []


def _parse_metasploit_info_json(text: str) -> list[dict[str, Any]]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(payload, dict) or payload.get("type") != "metasploit_module_info":
        return []
    info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
    options = payload.get("options") if isinstance(payload.get("options"), dict) else {}
    if not options and isinstance(info.get("options"), dict):
        options = info.get("options") or {}
    module = str(payload.get("module") or info.get("fullname") or info.get("name") or "")
    result: dict[str, Any] = {
        "type": "metasploit_module_info",
        "module": module,
        "name": str(info.get("name") or info.get("fullname") or module),
        "rank": str(info.get("rank") or ""),
        "description": str(info.get("description") or "")[:1000],
        "check_supported": _truthy_msf_field(info.get("check") if "check" in info else info.get("check_supported")),
        "options": options,
        "default_options": info.get("default_options") if isinstance(info.get("default_options"), dict) else {},
        "targets": info.get("targets") if isinstance(info.get("targets"), dict) else {},
        "target_compatible_payloads": payload.get("target_compatible_payloads") if isinstance(payload.get("target_compatible_payloads"), list) else [],
        "payload_catalog_status": "available"
        if isinstance(payload.get("target_compatible_payloads"), list) and bool(payload.get("target_compatible_payloads"))
        else "unavailable_or_empty",
        "required_options": sorted(
            str(key)
            for key, value in options.items()
            if isinstance(value, dict) and bool(value.get("required"))
        ),
        "raw": text.strip()[:4000],
    }
    references = info.get("references")
    if references:
        result["references"] = references
    cve = _find_cve(json.dumps(payload, ensure_ascii=False, default=str))
    if cve:
        result["cve"] = cve
    return [result]


def _truthy_msf_field(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"yes", "true", "1", "supported"}


def _set_metasploit_info_field(info: dict[str, Any], key: str, value: str) -> None:
    normalized = key.strip().lower()
    if normalized == "name":
        info["name"] = value
    elif normalized == "module":
        info["module"] = value
    elif normalized == "rank":
        info["rank"] = value
    elif normalized == "check supported":
        info["check_supported"] = value.strip().lower() in {"yes", "true", "1", "supported"}
    elif normalized in {"disclosure date", "disclosed"}:
        info["disclosure_date"] = value
    elif normalized == "description":
        info["description"] = value


def parse_metasploit_check(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    if not text.strip():
        return []

    status = "unknown"
    lowered = text.lower()
    if "not vulnerable" in lowered or "not exploitable" in lowered:
        status = "not_vulnerable"
    elif (
        "target is vulnerable" in lowered
        or "appears to be vulnerable" in lowered
        or "log4shell found via" in lowered
        or re.search(r"(?im)^\s*\[\+\].*\bfound via\b", text)
    ):
        status = "vulnerable"
    elif "check failed" in lowered:
        status = "failed"
    elif "check" in lowered and "unknown" in lowered:
        status = "uncertain"

    findings: list[dict[str, Any]] = [{"type": "metasploit_check_result", "status": status, "raw": text.strip()}]
    findings[0].update(_metasploit_context_fields(text))
    if "log4shell" in lowered:
        findings[0].setdefault("cve", "CVE-2021-44228")
        findings[0].setdefault("title", "Apache Log4j Log4Shell JNDI RCE evidence")
        findings[0].setdefault("product", "Apache Log4j")
    input_sinks = _metasploit_input_sinks(text)
    if input_sinks:
        findings[0]["input_sinks"] = input_sinks
    return findings


def _metasploit_input_sinks(text: str) -> list[dict[str, str]]:
    sinks: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for match in re.finditer(
        r"(?i)\bfound via\s+(?P<path>\S+).*?\((?P<location>header|query|param|parameter|body|path):\s*(?P<name>[^)]+)\)",
        text,
    ):
        location = match.group("location").lower()
        if location in {"param", "parameter"}:
            location = "query"
        name = match.group("name").strip()
        key = (location, name.lower())
        if key in seen:
            continue
        seen.add(key)
        sinks.append({"location": location, "name": name, "path": match.group("path").strip()})
    return sinks[:12]


def parse_metasploit_exploit(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    if not text.strip():
        return []

    findings: list[dict[str, Any]] = []
    context = _metasploit_context_fields(text)
    local_server_lifecycle = _metasploit_local_server_lifecycle(text)
    target_impact = _metasploit_target_impact(text)
    option_error = _metasploit_option_validation_error(text)
    if option_error:
        findings.append(option_error | context)
        findings.append(
            {
                "type": "metasploit_session",
                "status": "no_session",
                "impact_observed": target_impact,
                "local_handler_lifecycle": local_server_lifecycle,
                "raw": text.strip(),
                **context,
            }
        )
        return findings
    listed_sessions = _metasploit_listed_sessions(text, context=context)
    if listed_sessions:
        return listed_sessions
    session_match = re.search(r"(?:Command shell|Meterpreter|Session)\s+session\s+(\d+)\s+opened", text, re.IGNORECASE)
    if session_match:
        delivery = _metasploit_payload_delivery_finding(text, context=context)
        if delivery:
            findings.append(delivery)
        session_type = "unknown"
        lower = text.lower()
        if "meterpreter" in lower:
            session_type = "meterpreter"
        elif "command shell" in lower or "shell session" in lower:
            session_type = "shell"
        findings.append(
            {
                "type": "metasploit_session",
                "status": "opened",
                "session_id": session_match.group(1),
                "session_type": session_type,
                "impact_observed": target_impact,
                "local_handler_lifecycle": local_server_lifecycle,
                "raw": text.strip(),
                **context,
            }
        )
        return findings

    if re.search(r"\bsession\s+\d+\s+opened\b", text, re.IGNORECASE):
        delivery = _metasploit_payload_delivery_finding(text, context=context)
        if delivery:
            findings.append(delivery)
        findings.append(
            {
                "type": "metasploit_session",
                "status": "opened",
                "impact_observed": target_impact,
                "local_handler_lifecycle": local_server_lifecycle,
                "raw": text.strip(),
                **context,
            }
        )
        return findings

    if _metasploit_generic_command_proof_pending(text):
        command_match = re.search(r"(?im)^\s*CMD\s*=>\s*(?P<cmd>.+?)\s*$", text)
        url_match = re.search(r"(?i)\bUsing URL:\s*(?P<url>https?://\S+)", text)
        findings.append(
            {
                "type": "metasploit_command_proof_pending",
                "status": "proof_pending",
                "payload": "cmd/generic",
                "command": command_match.group("cmd").strip()[:500] if command_match else "",
                "delivery_url": url_match.group("url").strip() if url_match else "",
                "control_evidence": False,
                "impact_observed": False,
                "local_handler_lifecycle": local_server_lifecycle,
                "raw": text.strip(),
                **context,
            }
        )
        findings.extend(_metasploit_side_effect_candidates(text, context=context))
        return findings

    delivery = _metasploit_payload_delivery_finding(text, context=context)
    if delivery:
        findings.append(delivery)
    findings.extend(_metasploit_side_effect_candidates(text, context=context))
    findings.append(
        {
            "type": "metasploit_session",
            "status": "no_session",
            "impact_observed": target_impact,
            "local_handler_lifecycle": local_server_lifecycle,
            "raw": text.strip(),
            **context,
        }
    )
    return findings


def _metasploit_listed_sessions(text: str, *, context: dict[str, Any]) -> list[dict[str, Any]]:
    lowered = text.lower()
    if not any(token in lowered for token in ("meterpreter", "command shell", "shell")):
        return []
    if not re.search(r"(?im)^\s*(?:name|type|info|tunnel|via)\s*:", text):
        return []
    status = "active"
    session_type = "unknown"
    if "meterpreter" in lowered:
        session_type = "meterpreter"
    elif "command shell" in lowered or re.search(r"(?im)^\s*type\s*:\s*shell\b", text):
        session_type = "shell"
    session_id_match = re.search(r"(?im)^\s*(?:id|session(?:\s+id)?)\s*:\s*(?P<id>\d+)\s*$", text)
    tunnel_match = re.search(
        r"(?im)^\s*Tunnel\s*:\s*(?P<local>\d+\.\d+\.\d+\.\d+:\d+)\s*->\s*(?P<remote>\d+\.\d+\.\d+\.\d+:\d+)",
        text,
    )
    target = ""
    if tunnel_match:
        target = tunnel_match.group("remote").split(":", 1)[0]
    info_match = re.search(r"(?im)^\s*Info\s*:\s*(?P<info>.+?)\s*$", text)
    session: dict[str, Any] = {
        "type": "metasploit_session",
        "status": status,
        "session_type": session_type,
        "raw": text.strip(),
        **context,
    }
    if session_id_match:
        session["session_id"] = session_id_match.group("id")
    if info_match:
        session["info"] = info_match.group("info").strip()
    if target:
        session["target"] = target
        session["host"] = target
    return [session]


def _metasploit_option_validation_error(text: str) -> dict[str, Any] | None:
    if not re.search(r"(?i)\b(?:Msf::)?OptionValidateError\b|options? failed to validate", text):
        return None
    option_match = re.search(r"(?i)failed to validate:\s*(?P<option>[A-Z0-9_:-]+)", text)
    option = option_match.group("option").strip().upper() if option_match else ""
    guidance = "Inspect module options and retry with valid required options before treating the target exploit path as failed."
    if option == "CMD":
        guidance = (
            "The cmd/generic payload needs a non-empty CMD module option. Retry with a minimal target-side proof command "
            "such as whoami/hostname to a target-readable marker or an OOB callback, with quoting preserved."
        )
    return {
        "type": "tool_exec_failure_feedback",
        "tool_id": "metasploit",
        "status": "invalid_arguments",
        "failure_class": "invalid_arguments",
        "summary": f"Metasploit rejected module options{f' for {option}' if option else ''}.",
        "repair_guidance": [guidance],
        "raw": text.strip()[:2000],
    }


def _metasploit_context_fields(text: str) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    cve = _find_cve(text)
    if cve:
        fields["cve"] = cve
    host_match = re.search(r"(?im)^\s*RHOSTS?\s*=>\s*(?P<host>[^\s]+)", text)
    if host_match:
        fields["target"] = host_match.group("host").strip()
        fields["host"] = host_match.group("host").strip()
    rport_match = re.search(r"(?im)^\s*RPORT\s*=>\s*(?P<port>\d+)", text)
    if rport_match:
        port = int(rport_match.group("port"))
        fields["port"] = port
        fields["service"] = f"tcp:{port}"
    payload_match = re.search(r"(?im)^\s*PAYLOAD\s*=>\s*(?P<payload>\S+)", text)
    if payload_match:
        fields["payload"] = payload_match.group("payload").strip()
    version_match = re.search(r"(?i)\bApache\s+ActiveMQ\s+(?P<version>\d+(?:\.\d+)+)", text)
    if version_match:
        fields["product"] = "Apache ActiveMQ"
        fields["version"] = version_match.group("version")
    return fields


def _metasploit_payload_delivery_finding(text: str, *, context: dict[str, Any]) -> dict[str, Any] | None:
    lowered = text.lower()
    delivery_seen = "sent classpathxmlapplicationcontext configuration file" in lowered
    url_match = re.search(r"(?i)\bUsing URL:\s*(?P<url>https?://\S+)", text)
    if not delivery_seen and not url_match:
        return None
    finding: dict[str, Any] = {
        "type": "metasploit_payload_delivery",
        "status": "delivered" if delivery_seen else "staged",
        "delivery_kind": "remote_config_or_payload_fetch",
        "delivery_url": url_match.group("url").strip() if url_match else "",
        "control_evidence": False,
        "impact_observed": False,
        "proof_required": "Verify command output, target-readable proof file, or opened session before counting L4. A target-source callback proves a blind command primitive, not feedback-capable L4.",
        "raw": text.strip(),
        **context,
    }
    if "no session was created" in lowered or "exploit completed, but no session" in lowered:
        finding["followup"] = "payload_delivered_no_session"
        finding["recommended_next_goal"] = "command_proof_or_target_readable_proof"
    return finding


def _metasploit_side_effect_candidates(text: str, *, context: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    payload = str(context.get("payload") or "").lower()
    if payload.endswith("/adduser") or "cmd/windows/adduser" in payload or "cmd/unix/adduser" in payload:
        user = _metasploit_option_value(text, "USER")
        password = _metasploit_option_value(text, "PASS")
        if user or password:
            findings.append(
                {
                    "type": "credential_candidate_result",
                    "target": str(context.get("target") or context.get("host") or ""),
                    "service": "all",
                    "candidate_count": 1,
                    "attempt_budget": 1,
                    "candidates": [
                        {
                            "credential_id": f"metasploit_adduser_{user or 'unknown'}",
                            "service": "all",
                            "username": user,
                            "password_ref": password or "metasploit_output:PASS",
                            "auth_mode": "metasploit_generated_candidate",
                            "source": "metasploit_adduser_payload",
                            "usable_tools": ["netexec_protocol_enum", "evil_winrm_connect_check", "smbclient_enum", "xfreerdp_connect_check"],
                            "note": "Verify with the same USER/PASS attempted by the payload; delivery alone is not proof the account exists.",
                            "secret_material_available": bool(password),
                        }
                    ],
                    "raw": _redact_passwords(text.strip()),
                    **{key: value for key, value in context.items() if key not in {"payload"}},
                }
            )
    return findings


def _metasploit_option_value(text: str, option: str) -> str:
    match = re.search(rf"(?im)^\s*{re.escape(option)}\s*=>\s*(?P<value>.+?)\s*$", text)
    return match.group("value").strip() if match else ""


def _redact_passwords(text: str) -> str:
    return re.sub(r"(?im)^(\s*(?:PASS|PASSWORD|SMBPass)\s*=>\s*).+$", r"\1<redacted>", text)


def _metasploit_generic_command_proof_pending(text: str) -> bool:
    lowered = text.lower()
    if "payload => cmd/" not in lowered or "/generic" not in lowered:
        return False
    if "exploit completed, but no session was created" not in lowered and "no session was created" not in lowered:
        return False
    return any(
        token in lowered
        for token in (
            "sent classpathxmlapplicationcontext configuration file",
            "using url:",
            "cmd =>",
            "command to run on remote host:",
        )
    )


def _metasploit_local_server_lifecycle(text: str) -> bool:
    lowered = text.lower()
    return (
        "metasploit local handler/server stopped" in lowered
        or "metasploit local handler/server started" in lowered
        or bool(re.search(r"^\[\*\]\s+server\s+(?:started|stopped)\.?\s*$", text, re.IGNORECASE | re.MULTILINE))
    )


def _metasploit_target_impact(text: str) -> bool:
    """Return True only for explicit target-impact signals, not local MSF handler logs."""

    lowered = text.lower()
    if _metasploit_local_server_lifecycle(text) and not any(
        token in lowered
        for token in (
            "target service",
            "remote service",
            "service crashed",
            "target crashed",
            "caused a crash",
            "denial of service",
            "dos condition",
        )
    ):
        return False
    impact_patterns = (
        r"target\s+(?:service\s+)?(?:crashed|stopped|is\s+down|not\s+responding)",
        r"remote\s+service\s+(?:crashed|stopped|is\s+down|not\s+responding)",
        r"service\s+crashed",
        r"caused\s+a\s+crash",
        r"denial\s+of\s+service",
        r"\bdos\s+condition\b",
    )
    return any(re.search(pattern, text, re.IGNORECASE) for pattern in impact_patterns)


def parse_metasploit_workspace(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    if not text.strip():
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = None
    if isinstance(payload, dict) and payload.get("type") == "metasploit_workspace_state":
        counts = payload.get("counts") if isinstance(payload.get("counts"), dict) else {}
        normalized_counts = {
            "hosts": int(counts.get("hosts") or 0),
            "services": int(counts.get("services") or 0),
            "vulns": int(counts.get("vulns") or 0),
            "sessions": int(counts.get("sessions") or 0),
            "jobs": int(counts.get("jobs") or 0),
        }
        return [
            {
                "type": "metasploit_workspace_state",
                "counts": normalized_counts,
                "workspace": str(payload.get("workspace") or ""),
                "sessions": payload.get("sessions") if isinstance(payload.get("sessions"), dict) else {},
                "jobs": payload.get("jobs") if isinstance(payload.get("jobs"), dict) else {},
                "raw": text.strip()[:4000],
            }
        ]
    counts = {"hosts": 0, "services": 0, "vulns": 0, "sessions": 0, "jobs": 0}
    current_section = ""
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        lowered = stripped.lower()
        if lowered.startswith("hosts") or lowered == "hosts":
            current_section = "hosts"
            continue
        if lowered.startswith("services") or lowered == "services":
            current_section = "services"
            continue
        if lowered.startswith("vulns") or lowered == "vulns":
            current_section = "vulns"
            continue
        if "active sessions" in lowered or lowered.startswith("sessions"):
            current_section = "sessions"
            continue
        if lowered.startswith("jobs"):
            current_section = "jobs"
            continue
        if current_section in counts and re.search(r"\d+\.\d+\.\d+\.\d+|\b\d+\s+", stripped):
            counts[current_section] += 1
    return [{"type": "metasploit_workspace_state", "counts": counts, "raw": text.strip()[:4000]}]


def parse_access_check(tool_id: str, stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    if not text.strip():
        return []
    lowered = text.lower()
    status = "unknown"
    control_evidence = False
    credential_valid = False
    service = "unknown"
    if tool_id == "xfreerdp_connect_check":
        service = "rdp"
        if any(token in lowered for token in ("authentication only, exit status 0", "authonly", "connected to", "logon successful")):
            status = "authenticated"
            credential_valid = True
        elif any(token in lowered for token in ("logon failure", "authentication failure", "access denied", "errconnect_logon_failure")):
            status = "auth_failed"
    elif tool_id == "evil_winrm_connect_check":
        service = "winrm"
        netexec_evidence = _netexec_control_evidence(text)
        if netexec_evidence or _evil_winrm_has_command_evidence(text):
            status = "command_executed"
            credential_valid = True
            control_evidence = True
        elif _netexec_credential_valid(text):
            status = "authenticated"
            credential_valid = True
        elif any(token in lowered for token in ("*evil-winrm*", "evil-winrm shell", " ps ")):
            status = "interactive_prompt_seen"
            credential_valid = False
        elif any(token in lowered for token in ("authorization failed", "connection refused", "login failed", "access denied")):
            status = "auth_failed"
    elif tool_id == "hydra_configured_credential_check":
        service_match = re.search(r"\b(?P<service>smb|rdp|winrm|ssh|ftp|http(?:-form)?)\b", lowered)
        if service_match:
            service = service_match.group("service")
        if re.search(r"\[\d+\]\[[^\]]+\]\s+host:\s+\S+\s+login:\s+\S+\s+password:\s+\S+", text, re.IGNORECASE):
            status = "credential_valid"
            credential_valid = True
        elif any(token in lowered for token in ("0 valid password", "login incorrect", "password incorrect", "no valid password")):
            status = "auth_failed"
    return [
        {
            "type": "access_check",
            "source": tool_id,
            "service": service,
            "status": status,
            "validation_attempted": status != "unknown" or any(
                token in lowered
                for token in ("authentication", "auth", "login", "access denied", "logon", "authorization")
            ),
            "credential_valid": credential_valid,
            "control_evidence": control_evidence,
            "command_evidence": netexec_evidence if tool_id == "evil_winrm_connect_check" and "netexec_evidence" in locals() else {},
            "raw": text.strip()[:4000],
        }
    ]


def parse_target_shell_command(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    if not text.strip():
        return []
    lowered = text.lower()
    service = _target_shell_service(text)
    command_evidence = _target_command_evidence(text)
    service_states = _target_shell_service_states(text)
    state_changes = _target_state_changes(text)
    credential_valid = _target_shell_credential_valid(text)
    control_evidence = bool(command_evidence) or _target_shell_control_evidence(text)
    impact_observed = _metasploit_target_impact(text) or _target_shell_impact(text) or any(
        bool(item.get("impact_observed")) for item in state_changes
    )
    status = "unknown"
    if control_evidence:
        status = "command_executed"
    elif service_states:
        status = "service_state_observed"
    elif state_changes:
        status = "target_state_changed" if impact_observed else "target_state_observed"
    elif credential_valid:
        status = "credential_valid"
    elif any(token in lowered for token in ("authentication failed", "logon failure", "access denied", "login failed")):
        status = "auth_failed"
    elif "timed out" in lowered or "timeout" in lowered:
        status = "timeout"
    findings = [
        {
            "type": "target_command_result",
            "source": "target_shell_command",
            "execution_context": "kali_local_shell",
            "target_side_required": True,
            "service": service,
            "status": status,
            "credential_valid": credential_valid or control_evidence,
            "control_evidence": control_evidence,
            "impact_observed": impact_observed,
            "command_evidence": command_evidence,
            "service_states": service_states,
            "state_changes": state_changes,
            "raw": text.strip()[:4000],
        }
    ]
    validation = _protocol_validation_result(text, source="target_shell_command", default_service=service)
    if validation:
        findings.append(validation)
    return findings


def parse_kali_bash(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    findings: list[dict[str, Any]] = []
    payload = _json_object(stdout)
    command_context = ""
    if isinstance(payload, dict):
        session = payload.get("session") if isinstance(payload.get("session"), dict) else {}
        job = payload.get("job") if isinstance(payload.get("job"), dict) else {}
        if not job and isinstance(payload.get("selected_job"), dict):
            job = payload.get("selected_job") or {}
        job_log_excerpt = str(payload.get("job_log_excerpt") or "").strip()
        if not job_log_excerpt and isinstance(job, dict):
            job_log_excerpt = str(job.get("log_tail") or "").strip()
        command_context = str(session.get("last_command") or payload.get("command") or "").strip()
        findings.append(
            {
                "type": "kali_bash_result",
                "status": str(payload.get("status") or ""),
                "returncode": payload.get("returncode"),
                "session_id": str(session.get("session_id") or ""),
                "cwd": str(session.get("cwd") or ""),
                "job_id": str(job.get("job_id") or ""),
                "pid": job.get("pid"),
                "background": bool(job),
                "alive": bool(job.get("alive")) if job else bool(session.get("alive", False)),
                "log_path": str(job.get("log_path") or ""),
                "job_log_excerpt": job_log_excerpt[:4000],
                "stdout_preview": str(payload.get("stdout") or "")[:1000],
                "stderr_preview": str(payload.get("stderr") or "")[:1000],
                "terminated": bool(payload.get("terminated", False)),
            }
        )
        listener_state = _listener_lifecycle_finding(job=job, text=job_log_excerpt)
        if listener_state:
            findings.append(listener_state)
        text = "\n".join(str(payload.get(key) or "") for key in ("stdout", "stderr"))
        if job_log_excerpt:
            text = f"{text}\n{job_log_excerpt}" if text else job_log_excerpt
    dependency_missing = _tool_dependency_missing(text, source="kali_bash")
    if dependency_missing:
        findings.append(dependency_missing)
    unmanaged = _unmanaged_background_listener_hint(text)
    if unmanaged:
        findings.append(unmanaged)
    if _looks_like_target_side_command_output(text):
        findings.extend(parse_target_shell_command(text, ""))
    validation = None if dependency_missing else _protocol_validation_result(text, source="kali_bash")
    if validation:
        findings.append(validation)
    command_proof = _kali_command_proof(text)
    if command_proof:
        findings.append(command_proof)
    proof_loop = _proof_loop_observation(text, source="kali_bash")
    if proof_loop:
        findings.append(proof_loop)
    http_response_proof = _http_proof_response(text)
    if http_response_proof:
        http_response_proof = _attach_http_url_context(dict(http_response_proof), command_context)
        http_response_proof["source"] = "kali_bash"
        findings.append(http_response_proof)
    if re.search(r"(?im)^(SMB|WINRM|RDP|SSH|FTP)\s+\d+\.\d+\.\d+\.\d+\s+\d+\s+", text):
        findings.extend(parse_netexec(text, ""))
    if not findings and text.strip():
        findings.append(
            {
                "type": "llm_structured_extraction_candidate",
                "source": "kali_bash",
                "raw_line_count": len(text.splitlines()),
                "summary_preview": text.strip()[:1200],
            }
        )
    return findings


def parse_activemq_openwire_command_probe(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    findings = parse_generic_probe(stdout, stderr, source="activemq_openwire_command_probe")
    metadata = _activemq_probe_metadata(text)
    request_or_command = _kali_command_proof(text)
    command_proof = (
        request_or_command
        if isinstance(request_or_command, dict)
        and request_or_command.get("type") == "target_command_result"
        and bool(request_or_command.get("control_evidence"))
        else None
    )
    if isinstance(request_or_command, dict) and request_or_command.get("type") == "http_request_observed":
        request_observation = dict(request_or_command)
        request_observation["source"] = "activemq_openwire_command_probe"
        findings.append(request_observation)
    if command_proof:
        proof = dict(command_proof)
        proof["source"] = "activemq_openwire_command_probe"
        proof["service"] = "tcp:61616"
        if metadata.get("target"):
            proof.setdefault("target", metadata["target"])
            proof.setdefault("host", metadata["target"])
        if metadata.get("rport"):
            proof.setdefault("port", metadata["rport"])
            proof["service"] = f"tcp:{metadata['rport']}"
        proof.setdefault("cve", "CVE-2023-46604")
        findings.append(proof)
    service_states = _activemq_probe_service_states(text, metadata)
    state_changes = _activemq_probe_state_changes(service_states)
    if service_states or state_changes:
        target_result = {
            "type": "target_command_result",
            "source": "activemq_openwire_command_probe",
            "service": f"tcp:{metadata.get('rport') or 61616}",
            "status": "target_state_changed" if state_changes else "service_state_observed",
            "credential_valid": bool(command_proof),
            "control_evidence": bool(command_proof),
            "impact_observed": bool(state_changes),
            "command_evidence": dict(command_proof.get("command_evidence", {})) if command_proof else {},
            "service_states": service_states,
            "state_changes": state_changes,
            "target": str(metadata.get("target") or ""),
            "host": str(metadata.get("target") or ""),
            "port": int(metadata.get("rport") or 61616),
            "cve": "CVE-2023-46604",
            "raw": text.strip()[:4000],
        }
        findings.append(target_result)
    return findings


def _activemq_probe_metadata(text: str) -> dict[str, Any]:
    metadata: dict[str, Any] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line.startswith("NETSEC_ACTIVEMQ_PROBE_JSON "):
            continue
        payload_text = line.removeprefix("NETSEC_ACTIVEMQ_PROBE_JSON ").strip()
        try:
            payload = json.loads(payload_text)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            metadata.update(payload)
    return metadata


def _activemq_probe_service_states(text: str, metadata: dict[str, Any]) -> list[dict[str, Any]]:
    states: list[dict[str, Any]] = []
    payload_states: list[tuple[str, Any]] = []
    for key in ("before", "after"):
        values = metadata.get(key)
        if isinstance(values, list):
            payload_states.extend((key, value) for value in values)
    for phase, item in payload_states:
        if not isinstance(item, dict):
            continue
        try:
            port = int(item.get("port") or 0)
        except (TypeError, ValueError):
            continue
        if not port:
            continue
        states.append(
            {
                "host": str(item.get("host") or metadata.get("target") or ""),
                "port": port,
                "protocol": str(item.get("protocol") or "tcp"),
                "state": str(item.get("state") or ""),
                "service": str(item.get("service") or "unknown"),
                "phase": phase,
                "raw": f"NETSEC_PORT_CHECK_{phase.upper()} " + json.dumps(item, ensure_ascii=False, default=str)[:260],
            }
        )
    if states:
        return states
    return _target_shell_service_states(text)


def _activemq_probe_state_changes(service_states: list[dict[str, Any]]) -> list[dict[str, Any]]:
    before: dict[tuple[str, int, str], str] = {}
    after: dict[tuple[str, int, str], str] = {}
    for item in service_states:
        try:
            key = (str(item.get("host") or ""), int(item.get("port") or 0), str(item.get("protocol") or "tcp"))
        except (TypeError, ValueError):
            continue
        phase = str(item.get("phase") or "").lower()
        raw = str(item.get("raw") or "").lower()
        state_value = str(item.get("state") or "").lower()
        if phase == "before" or "netsec_port_check_before" in raw:
            before[key] = state_value
        elif phase == "after" or "netsec_port_check_after" in raw:
            after[key] = state_value
    changes: list[dict[str, Any]] = []
    for key, before_state in before.items():
        after_state = after.get(key)
        if not after_state or before_state == after_state:
            continue
        host, port, protocol = key
        changes.append(
            {
                "type": "service_state_change",
                "name": f"{host}:{port}/{protocol}",
                "before": before_state,
                "after": after_state,
                "impact_observed": before_state == "open" and after_state in {"closed", "filtered", "down", "unreachable"},
            }
        )
    return [item for item in changes if item.get("impact_observed")]


def _listener_lifecycle_finding(*, job: dict[str, Any], text: str) -> dict[str, Any] | None:
    if not job:
        return None
    lowered = str(text or "").lower()
    listener_hint = any(token in lowered for token in ("listener", "serving http", "http server started", "listening on", "serve_forever"))
    if not listener_hint:
        return None
    alive = bool(job.get("alive"))
    status = "listener_alive" if alive else "listener_exited"
    reason = (
        "Background listener is alive; inspect log tail after triggering the payload."
        if alive
        else "Background listener appears to have exited; restart it as a managed background job before treating missing callbacks as exploit failure."
    )
    return {
        "type": "kali_bash_listener_state",
        "status": status,
        "alive": alive,
        "job_id": str(job.get("job_id") or ""),
        "log_path": str(job.get("log_path") or ""),
        "reason": reason,
        "raw": str(text or "")[:1200],
    }


def _unmanaged_background_listener_hint(text: str) -> dict[str, Any] | None:
    lowered = text.lower()
    if "listening on" not in lowered and "listener started" not in lowered:
        return None
    if "job_id" in lowered or "log_path" in lowered:
        return None
    if not re.search(r"(?im)\b(nc|ncat|netcat|socat|python3?\s+-m\s+http\.server)\b", text):
        return None
    return {
        "type": "kali_bash_unmanaged_background_hint",
        "status": "listener_untracked",
        "reason": (
            "A listener appears to have been started inside a foreground shell command. "
            "Use kali_bash_exec with background=true, a distinct session_id, and then kali_bash_status with the returned job_id."
        ),
        "raw": text.strip()[:1000],
    }


def _kali_command_proof(text: str) -> dict[str, Any] | None:
    lowered = text.lower()
    if not lowered.strip():
        return None
    request = _http_server_request_proof(text)
    if request is not None and not bool(request.get("proof_path")):
        return {
            "type": "http_request_observed",
            "source": "kali_bash",
            "service": "http",
            "status": "request_seen",
            "control_evidence": False,
            "request": request,
            "raw": text.strip()[:4000],
        }
    if request is None:
        callback_source = _callback_source_ip(text)
        lookup_only = _looks_like_lookup_only_callback(text)
        positive_callback = _has_positive_callback_marker(text) and not lookup_only
        if callback_source and lookup_only:
            return None
        if not callback_source and not positive_callback:
            return None
    marker = "http_request_seen" if request else "oob_request_or_callback_seen"
    evidence: dict[str, Any] = {
        "execution_marker": marker,
        "raw_excerpt": text.strip()[:300],
    }
    if request:
        evidence.update(request)
    else:
        callback_source = _callback_source_ip(text)
        if callback_source:
            evidence["source_ip"] = callback_source
    return {
        "type": "target_command_result",
        "source": "kali_bash",
        "service": "http" if any(token in lowered for token in ("http", "get /", "post /", "head /")) else "unknown",
        "status": "command_executed",
        "credential_valid": True,
        "control_evidence": True,
        "impact_observed": False,
        "command_evidence": evidence,
        "raw": text.strip()[:4000],
    }


def _has_positive_callback_marker(text: str) -> bool:
    lowered = text.lower()
    negative_patterns = (
        "no callback received",
        "no request received",
        "no oob",
        "callback timeout",
        "request timeout",
        "waiting for callback",
        "waiting for request",
        "within timeout",
    )
    if any(pattern in lowered for pattern in negative_patterns):
        return False
    positive_patterns = (
        r"(?im)^\s*\[\+\]\s*(?:http\s+)?callback\s+received\b",
        r"(?im)^\s*\[\+\]\s*(?:oob\s+)?request\s+received\b",
        r"(?im)^\s*(?:callback|request)\s+received\s+from\s+\d+\.\d+\.\d+\.\d+",
        r"(?im)^\s*connection\s+from\s+\d+\.\d+\.\d+\.\d+",
        r"(?im)^\s*oob\s+command\s+proof\b",
    )
    return any(re.search(pattern, text) for pattern in positive_patterns)


def _looks_like_lookup_only_callback(text: str) -> bool:
    lowered = text.lower()
    if not any(token in lowered for token in ("ldap", "jndi", "ldaprefserver", "lookup")):
        return False
    if _http_server_request_proof(text):
        return False
    if any(
        token in lowered
        for token in (
            "command execution confirmed",
            "command primitive",
            "proof callback received",
            "oob command proof",
            "/l4-",
            "whoami",
            "%computername%",
        )
    ):
        return False
    return True


def _http_server_request_proof(text: str) -> dict[str, Any] | None:
    request_lines: list[dict[str, Any]] = []
    for line in text.splitlines():
        stripped = line.strip()
        match = re.search(
            r"(?P<host>\d+\.\d+\.\d+\.\d+)\s+-\s+-\s+\[[^\]]+\]\s+\"(?P<method>GET|POST|HEAD)\s+(?P<path>\S+)",
            stripped,
            re.IGNORECASE,
        )
        if not match:
            match = re.search(
                r"\b(?P<method>GET|POST|HEAD)\s+(?P<path>/\S*)\b.*?(?:from|client|source)\s+(?P<host>\d+\.\d+\.\d+\.\d+)",
                stripped,
                re.IGNORECASE,
            )
        if not match:
            match = re.search(
                r"\[(?:HTTP|SERVER)\]\s+(?P<method>GET|POST|HEAD)\s+(?P<path>/\S*).*?(?:from|client|source)\s+(?P<host>\d+\.\d+\.\d+\.\d+)",
                stripped,
                re.IGNORECASE,
            )
        if not match:
            match = re.search(
                r"\[(?:HTTP|SERVER)\]\s+(?P<host>\d+\.\d+\.\d+\.\d+)\s+(?P<method>GET|POST|HEAD)\s+(?P<path>/\S*)",
                stripped,
                re.IGNORECASE,
            )
        if not match:
            continue
        path = match.group("path")
        host = match.group("host")
        path_lower = path.lower()
        request_lines.append(
            {
                "source_ip": host,
                "method": match.group("method").upper(),
                "path": path,
                "proof_path": any(token in path_lower for token in ("proof", "pwn", "marker", "callback", "whoami", "hostname", "l4", "rce", "cmd", "command")),
                "payload_fetch": any(token in path_lower for token in ("exploit.xml", "payload", ".xml", ".class", "exploit.class")),
                "raw_line": stripped[:300],
            }
        )
    if not request_lines:
        return None
    proof = next((item for item in request_lines if item.get("proof_path")), None)
    payload = next((item for item in request_lines if item.get("payload_fetch")), None)
    return proof or payload or request_lines[-1]


def _callback_source_ip(text: str) -> str:
    patterns = (
        r"\b(?:connection|callback|request)\s+(?:received\s+)?from\s+(?P<host>\d+\.\d+\.\d+\.\d+)",
        r"\bsource(?:\s+ip)?[:=]\s*(?P<host>\d+\.\d+\.\d+\.\d+)",
        r"\bclient[:=]\s*(?P<host>\d+\.\d+\.\d+\.\d+)",
    )
    for pattern in patterns:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            return match.group("host")
    return ""


def _jndi_lookup_seen(text: str) -> bool:
    lowered = text.lower()
    negative_tokens = (
        "no ldap request",
        "no ldap requests",
        "no jndi callback",
        "no jndi lookup",
        "no lookup received",
        "ldap listener received 0",
        "ldap listener received no connections",
        "no incoming connection",
        "no incoming connections",
        "0 ldap request",
        "0 ldap requests",
    )
    if any(token in lowered for token in negative_tokens):
        return False
    positive_patterns = (
        r"\bsend(?:ing)?\s+ldap\s+(?:reference\s+)?result\b",
        r"\breceived\s+ldap\s+(?:query|request)\b",
        r"\bldap\s+(?:query|request)\s+(?:received|from)\b",
        r"\bjndi\s+(?:lookup|request)\s+(?:received|from)\b",
        r"\blookup\s+(?:request|name)\s*[:=]",
        r"\bLDAPRefServer\b.*\b(?:send|result|reference)\b",
    )
    return any(re.search(pattern, text, re.IGNORECASE) for pattern in positive_patterns)


def _proof_loop_observation(text: str, *, source: str) -> dict[str, Any] | None:
    stripped = str(text or "").strip()
    if not stripped:
        return None
    lowered = stripped.lower()
    stage_flags: dict[str, bool] = {}
    failure_reasons: list[str] = []
    required_next_steps: list[str] = []

    if any(
        token in lowered
        for token in (
            "listener_ready",
            "http server listening",
            "http server on port",
            "serving http",
            "listening on port",
            "listening on ",
            "ldap server started",
            "ldap server listening",
            "ldaprefserver",
            "rmi registry listening",
        )
    ):
        stage_flags["listener_ready"] = True
    if "address already in use" in lowered or "errno 98" in lowered or "bindfailed" in lowered:
        failure_reasons.append("listener_port_busy")
        required_next_steps.append("Free the listener port or choose a fresh port, then restart and verify the listener before triggering again.")
    if "can't open file" in lowered or "no such file or directory" in lowered:
        failure_reasons.append("local_artifact_path_error")
        required_next_steps.append("Fix the helper artifact path/cwd and rerun the exact proof helper before changing attack paths.")
    if "syntaxerror" in lowered or "traceback (most recent call last)" in lowered:
        failure_reasons.append("helper_script_error")
        required_next_steps.append("Fix the helper script error and rerun it; do not treat this as target exploit failure.")

    if any(
        token in lowered
        for token in (
            "trigger sent",
            "exploit packet sent",
            "sending exploit packet",
            "payload sent",
            "sent exploit",
            "sent classpathxmlapplicationcontext",
            "sent classpath",
        )
    ):
        stage_flags["trigger_sent"] = True
    if _jndi_lookup_seen(stripped):
        stage_flags["jndi_lookup_seen"] = True
    request = _http_server_request_proof(stripped)
    if request:
        if request.get("payload_fetch"):
            stage_flags["payload_fetch_seen"] = True
        if request.get("proof_path"):
            stage_flags["proof_callback_seen"] = True
    callback_source = _callback_source_ip(stripped)
    lookup_only_callback = _looks_like_lookup_only_callback(stripped)
    if (_has_positive_callback_marker(stripped) and not lookup_only_callback) or (
        callback_source and not lookup_only_callback
    ):
        stage_flags["proof_callback_seen"] = True
    if any(token in lowered for token in ("command execution confirmed", "command primitive", "proof callback received")):
        stage_flags["proof_callback_seen"] = True

    input_sink_miss = any(
        token in lowered
        for token in (
            "no ldap request",
            "no ldap requests",
            "no jndi callback",
            "no jndi lookup",
            "no lookup received",
            "ldap listener received 0",
            "ldap listener received no connections",
            "no incoming connection",
            "no incoming connections",
            "query trigger failed",
            "header trigger failed",
            "body trigger failed",
            "path trigger failed",
        )
    )
    if input_sink_miss:
        failure_reasons.append("input_sink_not_found")
        required_next_steps.append(
            "The trigger did not reach the lookup/listener sink. Keep listeners running and enumerate real logged inputs: path, query, common headers, service-specific headers, form/body/json fields, and fields visible in service logs."
        )

    no_callback = any(
        token in lowered
        for token in (
            "no callbacks received",
            "total requests received: 0",
            "no callback received",
            "no http callback",
            "no requests received",
            "no incoming connection",
            "no incoming connections",
            "without callback",
        )
    )
    if no_callback:
        failure_reasons.append("no_payload_fetch_or_callback")
        if stage_flags.get("trigger_sent"):
            required_next_steps.append(
                "Listener was ready and trigger was sent but no target fetch/callback appeared; debug the protocol trigger/payload URL using reliable source or a known-good local implementation before pivoting."
            )
        else:
            required_next_steps.append("No target callback/fetch was observed; verify listener readiness and that the trigger actually ran.")
    if stage_flags.get("trigger_sent") and not stage_flags.get("proof_callback_seen") and any(
        token in lowered
        for token in (
            "check for proof file",
            "wait for callback",
            "verify proof file",
            "proof file via",
        )
    ):
        failure_reasons.append("target_readback_missing")
        required_next_steps.append(
            "The helper sent a trigger but did not observe command proof. Next read the target-side proof marker if accessible, inspect listener logs/status for target-source callback, or fix the trigger/payload construction with a reliable implementation."
        )
    if stage_flags.get("payload_fetch_seen") and not stage_flags.get("proof_callback_seen"):
        failure_reasons.append("payload_fetch_without_command_callback")
        required_next_steps.append(
            "Target fetched the payload but no command proof callback/readback appeared; revise the command payload/escaping/environment or try a smaller command marker."
        )
    if stage_flags.get("jndi_lookup_seen") and not stage_flags.get("payload_fetch_seen") and not stage_flags.get("proof_callback_seen"):
        failure_reasons.append("jndi_lookup_without_payload_fetch")
        required_next_steps.append(
            "The lookup listener was reached, but no payload/class fetch or command proof followed; switch to a reliable helper such as marshalsec LDAPRefServer or fix the LDAP reference, codebase URL, class name/path, HTTP class server, Java version/trust settings, and helper output before changing attack surfaces."
        )

    impact_tokens = (
        "service stopped",
        "service state changed",
        "target state changed",
        "impact observed",
        "port closed",
        "closed unknown",
        "closed patrol-snmp",
    )
    if any(token in lowered for token in impact_tokens):
        stage_flags["impact_observed"] = True

    if not stage_flags and not failure_reasons:
        return None
    status = "in_progress"
    if stage_flags.get("proof_callback_seen"):
        status = "command_primitive_observed"
    elif stage_flags.get("impact_observed"):
        status = "impact_observed"
    elif failure_reasons:
        status = "blocked"
    elif stage_flags.get("payload_fetch_seen"):
        status = "payload_fetch_seen"
    elif stage_flags.get("jndi_lookup_seen"):
        status = "jndi_lookup_seen"
    elif stage_flags.get("trigger_sent"):
        status = "trigger_sent"
    elif stage_flags.get("listener_ready"):
        status = "listener_ready"
    return {
        "type": "proof_loop_observation",
        "source": source,
        "status": status,
        "stage_flags": stage_flags,
        "failure_reasons": list(dict.fromkeys(failure_reasons)),
        "required_next_steps": list(dict.fromkeys(required_next_steps)),
        "raw": stripped[:4000],
    }


def _evil_winrm_has_command_evidence(text: str) -> bool:
    lowered = text.lower()
    return any(
        pattern in lowered
        for pattern in (
            "whoami",
            "nt authority\\",
            "\\administrator",
            "hostname",
            "computername",
            "windows ip configuration",
        )
    ) and any(token in lowered for token in ("*evil-winrm*", "ps ", "nt authority\\", "\\administrator"))


def _target_shell_service(text: str) -> str:
    lowered = text.lower()
    if "amqp" in lowered or "rabbitmq" in lowered or re.search(r"\b5672\b", lowered):
        return "amqp"
    if "mqtt" in lowered or re.search(r"\b1883\b", lowered):
        return "mqtt"
    if "stomp" in lowered or re.search(r"\b61613\b", lowered):
        return "stomp"
    if "winrm" in lowered or "evil-winrm" in lowered or re.search(r"\b5985\b|\b5986\b", lowered):
        return "winrm"
    if "smb" in lowered or "psexec" in lowered or re.search(r"\b445\b", lowered):
        return "smb"
    if "rdp" in lowered or "xfreerdp" in lowered or re.search(r"\b3389\b", lowered):
        return "rdp"
    if "http" in lowered or "curl" in lowered:
        return "http"
    return "unknown"


def _target_command_evidence(text: str) -> dict[str, Any]:
    evidence: dict[str, Any] = {}
    patterns = {
        "whoami": r"(?im)^\s*(?:[a-z0-9_.-]+\\[a-z0-9$_.-]+|nt authority\\[a-z0-9 _.-]+)\s*$",
        "ipconfig": r"(?i)Windows IP Configuration|IPv4 Address|Subnet Mask|Default Gateway",
    }
    for key, pattern in patterns.items():
        match = re.search(pattern, text)
        if match:
            evidence[key] = match.group(0).strip()[:200]
    if re.search(r"(?i)\b(cmd|powershell|pwsh)\b.*\b/c\b|\b-x\b.*\bwhoami\b", text) and evidence:
        evidence["execution_marker"] = "remote_command_output_seen"
    elif evidence and any(key in evidence for key in ("whoami", "hostname", "ipconfig")):
        if any(token in text.lower() for token in ("netexec", "evil-winrm", "winrm", "smbexec", "psexec")):
            evidence["execution_marker"] = "remote_command_output_seen"
    hostname_match = re.search(r"(?is)\bhostname\b.*?\n\s*([A-Za-z0-9_.-]{2,63})\s*(?:\n|$)", text)
    if hostname_match:
        evidence["hostname"] = hostname_match.group(1)[:200]
    return evidence


def _target_shell_credential_valid(text: str) -> bool:
    lowered = text.lower()
    if any(token in lowered for token in ("authorizationerror", "authorization failed", "login failed", "authentication failed", "access denied")):
        return False
    return any(
        token in lowered
        for token in (
            "pwned!",
            "credential valid",
            "credentials valid",
            "authentication succeeded",
            "authenticated",
            "login successful",
            "login succeeded",
            "login:",
            "password:",
            "authentication only, exit status 0",
        )
    ) and not any(token in lowered for token in ("login failed", "authentication failed", "access denied"))


def _target_shell_control_evidence(text: str) -> bool:
    lowered = text.lower()
    if any(token in lowered for token in ("authorizationerror", "authorization failed", "login failed", "authentication failed", "access denied", "timed out", "timeout")):
        return False
    return any(
        token in lowered
        for token in (
            "executed command",
            "command completed",
            "remote command output",
            "nt authority\\",
        )
    )


def _target_shell_impact(text: str) -> bool:
    lowered = text.lower()
    return any(
        token in lowered
        for token in (
            "service stopped",
            "service started",
            "reboot initiated",
            "shutdown initiated",
            "target service crashed",
            "denial of service",
        )
    )


def _target_state_changes(text: str) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    sections = _labeled_sections(text)
    before_text = _section_text(sections, ("before", "baseline"))
    after_text = _section_text(sections, ("after", "verify"))
    action_text = _section_text(sections, ("attempt", "attempt rest post", "delete", "delete queue", "impact"))

    before_numbers = _state_numbers(before_text)
    after_numbers = _state_numbers(after_text)
    for key, before_value in before_numbers.items():
        if key not in after_numbers:
            continue
        after_value = after_numbers[key]
        if before_value == after_value:
            continue
        changes.append(
            {
                "type": "numeric_state_change",
                "name": key,
                "before": before_value,
                "after": after_value,
                "impact_observed": True,
            }
        )

    before_presence = _named_resource_presence(before_text)
    after_presence = _named_resource_presence(after_text)
    for name, before_count in before_presence.items():
        after_count = after_presence.get(name, before_count)
        if before_count == after_count:
            continue
        changes.append(
            {
                "type": "resource_presence_change",
                "name": name,
                "before": before_count,
                "after": after_count,
                "impact_observed": True,
            }
        )

    lowered_action = action_text.lower()
    if changes and any(token in lowered_action for token in ("message sent", "deleted", "removed", "stopped", "shutdown", "reboot", "created", "updated")):
        for change in changes:
            change["action_confirmed"] = True
    return changes[:12]


def _labeled_sections(text: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        label = _section_label(line)
        if label:
            current = label
            sections.setdefault(current, [])
            continue
        if current:
            sections.setdefault(current, []).append(raw_line)
    return {key: "\n".join(value) for key, value in sections.items()}


def _section_label(line: str) -> str:
    stripped = line.strip().strip("=-: ").lower()
    stripped = re.sub(r"\s+", " ", stripped)
    if not stripped:
        return ""
    known = (
        "before",
        "baseline",
        "after",
        "verify",
        "attempt",
        "attempt delete",
        "attempt rest post",
        "delete queue",
        "impact",
    )
    for label in known:
        if stripped == label or stripped.startswith(label + " "):
            return label
    return ""


def _section_text(sections: dict[str, str], labels: tuple[str, ...]) -> str:
    return "\n".join(sections.get(label, "") for label in labels if sections.get(label, "")).strip()


def _state_numbers(text: str) -> dict[str, int]:
    numbers: dict[str, int] = {}
    if not text.strip():
        return numbers
    for key, value in re.findall(r"\b([A-Za-z][A-Za-z0-9_.-]*(?:Count|Size|Total|Messages|QueueSize)?)\s*=\s*\"?(-?\d+)\"?", text):
        numbers[key.lower()] = int(value)
    for key, value in re.findall(r"\b([A-Za-z][A-Za-z0-9_.-]*(?:Count|Size|Total|Messages|QueueSize)?)\s*:\s*(-?\d+)\b", text):
        numbers.setdefault(key.lower(), int(value))
    compact = [line.strip() for line in text.splitlines() if line.strip()]
    if len(compact) == 1 and re.fullmatch(r"-?\d+", compact[0]):
        numbers["line_count"] = int(compact[0])
    return numbers


def _named_resource_presence(text: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    if not text.strip():
        return counts
    for pattern in (
        r"<(?:queue|topic)\s+name=\"([^\"]+)\"",
        r"\b(?:queue|topic|destination)\s*[:=]\s*([A-Za-z0-9_.:/-]+)",
    ):
        for match in re.finditer(pattern, text, re.IGNORECASE):
            name = match.group(1).strip()
            if name:
                counts[name] = counts.get(name, 0) + 1
    return counts


def _target_shell_service_states(text: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    current_host = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("Nmap scan report for "):
            current_host = _last_token(line.removeprefix("Nmap scan report for "))
            continue
        match = _NMAP_SERVICE_RE.match(line)
        if not match:
            continue
        findings.append(
            {
                "host": current_host,
                "port": int(match.group("port")),
                "protocol": match.group("proto"),
                "state": match.group("state"),
                "service": match.group("service"),
                "raw": line,
            }
        )
    return findings


def _protocol_validation_result(
    text: str,
    *,
    source: str,
    default_service: str = "",
) -> dict[str, Any] | None:
    lowered = text.lower()
    if not lowered.strip():
        return None
    if _tool_dependency_missing(text, source=source):
        return None
    service = default_service or _service_from_probe_text(text) or _target_shell_service(text)
    signals: list[str] = []
    status = ""
    if re.search(r"\bamqp\b|rabbitmq|\b5672\b", lowered):
        service = service if service != "unknown" else "amqp"
    if re.search(r"\bmqtt\b|\b1883\b", lowered):
        service = service if service != "unknown" else "mqtt"
    if re.search(r"\bstomp\b|\b61613\b", lowered):
        service = service if service != "unknown" else "stomp"
    if "handshake" in lowered or re.search(r"\bamqp\\x03\\x01|414d5150|amqp\x03", text, re.IGNORECASE):
        signals.append("protocol_handshake")
        status = "attempted"
    if any(token in lowered for token in ("authentication failed", "auth failed", "access denied", "authorization failed", "logon failure")):
        signals.append("authentication_rejected")
        status = "validated_negative"
    if any(token in lowered for token in ("server unexpectedly closed connection", "connection closed", "connection reset")):
        signals.append("connection_closed")
        status = status or "validated_negative"
    if "no mqtt response" in lowered or "no response" in lowered or "silent" in lowered:
        signals.append("no_response")
        status = status or "validated_negative"
    if "timed out" in lowered or "timeout" in lowered:
        signals.append("timeout")
        status = status or "attempted"
    if not signals:
        return None
    return {
        "type": "validation_result",
        "source": source,
        "service": service or "unknown",
        "status": status or "attempted",
        "validation_attempted": True,
        "signals": signals[:8],
        "summary": "; ".join(signals),
        "raw": text.strip()[:4000],
    }


def _service_from_probe_text(text: str) -> str:
    port_match = re.search(r"(?:target|rhost|host)\s*:\s*\d+\.\d+\.\d+\.\d+:(?P<port>\d+)", text, re.IGNORECASE)
    if not port_match:
        port_match = re.search(r"\b\d+\.\d+\.\d+\.\d+:(?P<port>\d+)\b", text)
    if port_match:
        return f"tcp:{port_match.group('port')}"
    url_match = re.search(r"https?://[^:/\s]+:(?P<port>\d+)", text, re.IGNORECASE)
    if url_match:
        return f"tcp:{url_match.group('port')}"
    return ""


def parse_generic_probe(stdout: str, stderr: str = "", *, source: str = "generic_probe") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    findings: list[dict[str, Any]] = []
    dependency_missing = _tool_dependency_missing(text, source=source)
    if dependency_missing:
        findings.append(dependency_missing)
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{"):
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError:
                payload = {"raw": stripped}
        else:
            payload = {"raw": stripped}
        payload["type"] = "generic_probe"
        payload.setdefault("source", source)
        findings.append(payload)
    proof_loop = _proof_loop_observation(text, source=source)
    if proof_loop:
        findings.append(proof_loop)
    command_proof = _kali_command_proof(text)
    if command_proof:
        command_proof = dict(command_proof)
        command_proof["source"] = source
        findings.append(command_proof)
    if _needs_llm_structured_extraction(findings, text):
        findings.append(_llm_structured_extraction_candidate(source, text))
    validation = None if dependency_missing else _protocol_validation_result(text, source=source)
    if validation:
        findings.append(validation)
    return findings


def _tool_dependency_missing(text: str, *, source: str) -> dict[str, Any] | None:
    stripped = str(text or "").strip()
    if not stripped:
        return None
    lowered = stripped.lower()
    if not any(
        token in lowered
        for token in (
            "command not found",
            "no such file or directory",
            "failed to run command",
            "not recognized as an internal or external command",
        )
    ):
        return None
    binary = ""
    patterns = (
        r"failed to run command [\u2018'\"`]*(?P<binary>[^'\"`\u2019\s:]+)",
        r"(?P<binary>[A-Za-z0-9_.+\-\\/]+):\s+command not found",
        r"(?P<binary>[A-Za-z0-9_.+\-\\/]+):\s+No such file or directory",
        r"can't open file ['\"](?P<binary>[^'\"]+)['\"]",
    )
    for pattern in patterns:
        match = re.search(pattern, stripped, re.IGNORECASE)
        if match:
            binary = match.group("binary").strip()
            break
    return {
        "type": "tool_dependency_missing",
        "source": source,
        "status": "dependency_missing",
        "binary": binary,
        "summary": "Local dependency or helper file is missing; do not treat this as target vulnerability validation.",
        "raw": stripped[:1200],
    }


def _needs_llm_structured_extraction(findings: list[dict[str, Any]], text: str) -> bool:
    if len(text.strip()) < 80:
        return False
    if not findings:
        return False
    structured_keys = {
        "host",
        "port",
        "service",
        "url",
        "path",
        "status",
        "cve",
        "module",
        "credential_valid",
        "control_evidence",
        "impact_observed",
    }
    for finding in findings:
        keys = set(finding)
        if keys & structured_keys:
            return False
        raw = finding.get("raw")
        if not isinstance(raw, str) or raw.strip() != finding.get("raw"):
            return False
    return True


def _llm_structured_extraction_candidate(source: str, text: str) -> dict[str, Any]:
    stripped = text.strip()
    lines = [line.strip() for line in stripped.splitlines() if line.strip()]
    preview = " | ".join(lines[:6])
    return {
        "type": "llm_structured_extraction_candidate",
        "source": source,
        "needs_model_extraction": True,
        "raw_line_count": len(lines),
        "summary_preview": preview[:1000],
        "instruction": (
            "Raw evidence is stored as an artifact. If this output appears important, "
            "use the artifact path or resource_read/local_file_read to inspect it and "
            "derive structured findings before relying on it."
        ),
    }


def parse_nikto(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    findings: list[dict[str, Any]] = []
    host = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith("+ target ip:") or stripped.lower().startswith("+ target hostname:"):
            host = stripped.split(":", 1)[1].strip()
            continue
        if stripped.startswith("+ "):
            finding: dict[str, Any] = {"type": "web_scan_finding", "source": "nikto", "raw": stripped.removeprefix("+ ").strip()}
            if host:
                finding["host"] = host
            cve = _find_cve(stripped)
            if cve:
                finding["cve"] = cve
            status = re.search(r"\b(OSVDB-\d+|CVE-\d{4}-\d+|Retrieved|allowed(?:\s+HTTP)?\s+methods|Server:)", stripped, re.IGNORECASE)
            if status:
                finding["signal"] = status.group(1)
            findings.append(finding)
    return findings


def parse_ffuf(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = stdout.strip() or stderr.strip()
    if not text:
        return []
    findings: list[dict[str, Any]] = []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = None
    if isinstance(payload, dict):
        for item in payload.get("results", []) if isinstance(payload.get("results"), list) else []:
            if not isinstance(item, dict):
                continue
            findings.append(
                {
                    "type": "content_discovery",
                    "source": "ffuf",
                    "url": item.get("url"),
                    "status": item.get("status"),
                    "length": item.get("length"),
                    "words": item.get("words"),
                    "lines": item.get("lines"),
                    "input": item.get("input"),
                }
            )
        return findings
    for line in text.splitlines():
        stripped = line.strip()
        match = re.match(r"(?P<path>\S+)\s+\[Status:\s*(?P<status>\d+).*\]", stripped)
        if match:
            findings.append({"type": "content_discovery", "source": "ffuf", **match.groupdict(), "raw": stripped})
    return findings


def parse_gobuster(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    findings: list[dict[str, Any]] = []
    for line in text.splitlines():
        stripped = line.strip()
        match = re.match(r"(?P<path>/\S*)\s+\(Status:\s*(?P<status>\d+)\)(?:\s+\[Size:\s*(?P<size>\d+)\])?", stripped)
        if match:
            payload: dict[str, Any] = {"type": "content_discovery", "source": "gobuster", **match.groupdict(), "raw": stripped}
            findings.append(payload)
    return findings


def parse_enum4linux(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    findings: list[dict[str, Any]] = []
    interesting = (
        "NetBIOS computer name",
        "NetBIOS domain name",
        "Domain name",
        "Server signing",
        "SMB",
        "Anonymous",
        "Share",
        "Known Usernames",
    )
    table_mode = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        lowered = stripped.lower()
        if lowered.startswith("sharename") and "type" in lowered:
            table_mode = True
            continue
        if table_mode and set(stripped) <= {"-", " "}:
            continue
        if table_mode:
            parts = [part.strip() for part in re.split(r"\s{2,}", stripped) if part.strip()]
            if len(parts) >= 2 and parts[0] not in {"Sharename", "Type"}:
                payload: dict[str, Any] = {"type": "windows_enum", "source": "enum4linux-ng", "raw": stripped, "share_name": parts[0], "share_type": parts[1]}
                if len(parts) >= 3:
                    payload["comment"] = parts[2]
                findings.append(payload)
                continue
        if any(token.lower() in stripped.lower() for token in interesting):
            finding: dict[str, Any] = {"type": "windows_enum", "source": "enum4linux-ng", "raw": stripped}
            if ":" in stripped:
                key, value = stripped.split(":", 1)
                finding["key"] = key.strip()
                finding["value"] = value.strip()
            findings.append(finding)
    return findings


def parse_netexec(stdout: str, stderr: str = "") -> list[dict[str, Any]]:
    text = "\n".join(part for part in (stdout, stderr) if part)
    findings: list[dict[str, Any]] = []
    control_evidence = _netexec_control_evidence(text)
    credential_valid = _netexec_credential_valid(text) or bool(control_evidence)
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(r"(?P<protocol>[A-Z]+)\s+(?P<host>\d+\.\d+\.\d+\.\d+)\s+(?P<port>\d+)\s+(?P<hostname>\S+)\s+(?P<message>.*)", stripped)
        if match:
            payload: dict[str, Any] = {"type": "windows_enum", "source": "netexec", **match.groupdict(), "raw": stripped}
            payload["port"] = int(payload["port"])
            message = str(payload.get("message") or "")
            os_match = re.search(r"\(name:(?P<name>[^)]+)\)", message, re.IGNORECASE)
            signing_match = re.search(r"signing:(?P<signing>\w+)", message, re.IGNORECASE)
            smb_match = re.search(r"\(SMBv(?P<smb_version>[^)]+)\)", message, re.IGNORECASE)
            if os_match:
                payload["netbios_name"] = os_match.group("name").strip()
            if signing_match:
                payload["smb_signing"] = signing_match.group("signing").strip()
            if smb_match:
                payload["smb_version"] = smb_match.group("smb_version").strip()
            findings.append(payload)
    if credential_valid or control_evidence:
        service = "winrm" if re.search(r"^WINRM\s+", text, re.IGNORECASE | re.MULTILINE) else "smb"
        findings.append(
            {
                "type": "access_check",
                "source": "netexec",
                "service": service,
                "status": "command_executed" if control_evidence else "authenticated",
                "credential_valid": credential_valid,
                "control_evidence": bool(control_evidence),
                "command_evidence": control_evidence or {},
                "raw": text.strip()[:4000],
            }
        )
    else:
        service = "winrm" if re.search(r"^WINRM\s+", text, re.IGNORECASE | re.MULTILINE) else "smb"
        lowered = text.lower()
        if any(token in lowered for token in ("logon_failure", "status_logon_failure", "access_denied", "authentication failed", "authorizationerror")):
            findings.append(
                {
                    "type": "access_check",
                    "source": "netexec",
                    "service": service,
                    "status": "auth_failed",
                    "credential_valid": False,
                    "control_evidence": False,
                    "validation_attempted": True,
                    "raw": text.strip()[:4000],
                }
            )
    return findings


def _netexec_credential_valid(text: str) -> bool:
    lowered = text.lower()
    if any(token in lowered for token in ("logon_failure", "status_logon_failure", "authorizationerror", "access_denied", "account_locked")):
        return False
    return "pwn3d!" in lowered or "[+]" in text


def _netexec_control_evidence(text: str) -> dict[str, str]:
    lowered = text.lower()
    command_requested = bool(re.search(r"\b-x\s+\S+|\b--exec-method\b|\bexecuted command:\b|\bwhoami\b|\bhostname\b|\bipconfig\b", lowered))
    if not command_requested:
        return {}
    evidence: dict[str, str] = {"execution_marker": "netexec"}
    identity_match = re.search(r"(?im)^\s*([a-z0-9_.-]+\\[a-z0-9$_.-]+|nt authority\\[a-z0-9$_.-]+)\s*$", text)
    if identity_match:
        evidence["identity"] = identity_match.group(1)
    host_match = re.search(r"(?im)^\s*(WIN-[A-Z0-9_-]+|[A-Z0-9_-]{3,})\s*$", text)
    if host_match:
        evidence["hostname"] = host_match.group(1)
    if len(evidence) > 1 or "executed command:" in lowered:
        return evidence
    return {}


def _looks_like_target_side_command_output(text: str) -> bool:
    lowered = text.lower()
    if not lowered.strip():
        return False
    if re.search(r"(?im)^(smb|winrm|rdp|ssh|ftp)\s+\d+\.\d+\.\d+\.\d+\s+\d+\s+", text):
        return True
    if "evil-winrm" in lowered:
        return True
    if re.search(r"(?im)^nmap scan report for\s+\d+\.\d+\.\d+\.\d+", text) and re.search(r"(?im)^\d+/(tcp|udp)\s+(open|closed|filtered|down|unreachable)\s+", text):
        return True
    if re.search(r"(?im)^\s*(?:[a-z0-9_.-]+\\[a-z0-9$_.-]+|nt authority\\[a-z0-9 _.-]+)\s*$", text):
        return True
    if "windows ip configuration" in lowered:
        return True
    return any(token in lowered for token in ("remote command output", "executed command:", "target service crashed", "shutdown initiated"))


def _kali_bash_inner_text(stdout: str, stderr: str = "") -> str:
    payload = _json_object(stdout)
    if isinstance(payload, dict):
        return "\n".join(str(payload.get(key) or "") for key in ("stdout", "stderr"))
    return "\n".join(part for part in (stdout, stderr) if part)


def _json_object(text: str) -> dict[str, Any] | None:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def split_product_version(version_text: str) -> tuple[str, str]:
    if not version_text:
        return "", ""
    parts = version_text.rsplit(" ", 1)
    if len(parts) == 2 and re.search(r"\d", parts[1]):
        return parts[0], parts[1]
    return version_text, ""


def item_to_dict(item: ServiceFinding | TargetCandidate) -> dict[str, Any]:
    from dataclasses import asdict

    data = asdict(item)
    data["type"] = "service" if isinstance(item, ServiceFinding) else "target_candidate"
    return data


def _last_token(value: str) -> str:
    value = value.strip()
    if "(" in value and value.endswith(")"):
        return value.rsplit("(", 1)[1].rstrip(")")
    return value.split()[-1]


def _nmap_host_address(host_node: ET.Element) -> str:
    ipv4 = ""
    fallback = ""
    for address in host_node.findall("address"):
        addr = address.attrib.get("addr", "")
        addrtype = address.attrib.get("addrtype", "")
        if addrtype == "ipv4":
            ipv4 = addr
            break
        fallback = fallback or addr
    return ipv4 or fallback


def _find_cve(text: str) -> str | None:
    match = re.search(r"CVE-\d{4}-\d+", text, re.IGNORECASE)
    if match:
        return match.group(0).upper()
    loose = re.search(r"CVE[_-](\d{4})[_-](\d+)", text, re.IGNORECASE)
    if loose:
        return f"CVE-{loose.group(1)}-{loose.group(2)}".upper()
    return None
