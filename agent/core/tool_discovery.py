from __future__ import annotations

from dataclasses import dataclass, asdict
import glob
import os
import shutil
import threading
import time
from pathlib import Path
from typing import Any

from agent.core.tool_registry import ToolRegistry


@dataclass(frozen=True)
class KnownTool:
    binary: str
    category: str
    phases: tuple[str, ...]
    risk_level: str
    notes: str = ""
    path_globs: tuple[str, ...] = ()


KNOWN_KALI_TOOLS: tuple[KnownTool, ...] = (
    KnownTool("nmap", "discovery", ("target_confirmation", "port_discovery", "service_enumeration"), "medium"),
    KnownTool("arp-scan", "target_discovery", ("target_confirmation", "port_discovery"), "low"),
    KnownTool("fping", "target_discovery", ("target_confirmation", "port_discovery"), "low"),
    KnownTool("rustscan", "discovery", ("port_discovery",), "medium"),
    KnownTool("fscan", "host_surface_enumeration", ("target_confirmation", "port_discovery", "service_enumeration", "vulnerability_hypothesis"), "medium", "Fast authorized host/intranet surface enumeration. Full capability is visible; PolicyEngine classifies credential/PoC/exploit/command intent dynamically."),
    KnownTool("masscan", "discovery", ("port_discovery",), "high"),
    KnownTool("curl", "web_enumeration", ("service_enumeration", "web_enumeration", "validation"), "low"),
    KnownTool("whatweb", "web_enumeration", ("service_enumeration", "web_enumeration"), "low"),
    KnownTool("pd-httpx", "web_enumeration", ("service_enumeration", "web_enumeration"), "low"),
    KnownTool("nikto", "web_enumeration", ("web_enumeration", "vulnerability_hypothesis"), "medium"),
    KnownTool("ffuf", "web_enumeration", ("web_enumeration",), "medium"),
    KnownTool("gobuster", "web_enumeration", ("web_enumeration",), "medium"),
    KnownTool("feroxbuster", "web_enumeration", ("web_enumeration",), "medium"),
    KnownTool("nuclei", "vulnerability_validation", ("vulnerability_hypothesis", "validation"), "high"),
    KnownTool("searchsploit", "knowledge_lookup", ("vulnerability_hypothesis",), "low"),
    KnownTool("smbclient", "windows_enumeration", ("service_enumeration",), "low"),
    KnownTool("enum4linux-ng", "windows_enumeration", ("service_enumeration",), "medium"),
    KnownTool("netexec", "windows_enumeration", ("service_enumeration", "validation"), "high"),
    KnownTool("xfreerdp3", "windows_access", ("validation", "rce_confirmation"), "high"),
    KnownTool("evil-winrm", "windows_access", ("validation", "rce_confirmation"), "high"),
    KnownTool("msfconsole", "exploit_framework", ("vulnerability_hypothesis", "validation", "rce_confirmation"), "critical"),
    KnownTool("msfrpcd", "exploit_framework", ("vulnerability_hypothesis", "validation", "rce_confirmation"), "critical"),
    KnownTool("sqlmap", "web_validation", ("validation",), "high"),
    KnownTool("wpscan", "web_validation", ("vulnerability_hypothesis", "validation"), "medium"),
    KnownTool("hydra", "credential_testing", ("validation",), "critical"),
    KnownTool("john", "offline_analysis", ("validation",), "medium"),
    KnownTool("hashcat", "offline_analysis", ("validation",), "medium"),
    KnownTool("tlsx", "web_enumeration", ("service_enumeration", "web_enumeration", "validation"), "low", "TLS/certificate fingerprinting used by web-surface probes."),
    KnownTool("cdncheck", "target_confirmation", ("target_confirmation",), "low", "CDN/origin detection used to confirm whether a host is fronted by a CDN."),
    KnownTool("arjun", "web_enumeration", ("web_enumeration",), "low", "HTTP parameter discovery for web attack-surface enumeration."),
    KnownTool("wfuzz", "web_validation", ("web_enumeration", "validation"), "medium", "Web content/fuzz testing tool for parameter, path and header discovery."),
    KnownTool("jwt_tool", "web_validation", ("vulnerability_hypothesis", "validation"), "medium", "JWT token analysis and signature/algorithm testing."),
    KnownTool("ysoserial", "exploit_framework", ("vulnerability_hypothesis", "validation", "rce_confirmation"), "critical", "Java deserialization gadget generator for authorized lab exploitation."),
    KnownTool("phpggc", "exploit_framework", ("vulnerability_hypothesis", "validation", "rce_confirmation"), "critical", "PHP unserialize gadget generator for authorized lab exploitation."),
    KnownTool("impacket-mssqlclient", "windows_access", ("service_enumeration", "validation", "rce_confirmation"), "high", "Impacket MSSQL client for authenticated SQL service interaction."),
    KnownTool("impacket-psexec", "windows_access", ("rce_confirmation", "impact_validation"), "critical", "Impacket PsExec for authorized Windows remote command execution."),
    KnownTool("impacket-secretsdump", "windows_enumeration", ("validation",), "critical", "Impacket secrets dump for authorized credential/domain artifact extraction."),
    KnownTool("cewl", "web_enumeration", ("web_enumeration",), "low", "Site wordlist generator used to derive candidate credential material."),
    KnownTool("dnsrecon", "discovery", ("target_confirmation", "service_enumeration"), "low", "DNS enumeration and record discovery."),
    KnownTool("dnsx", "discovery", ("target_confirmation", "service_enumeration"), "low", "Fast DNS probing and record lookup."),
    KnownTool("ssh-audit", "service_enumeration", ("service_enumeration", "vulnerability_hypothesis"), "low", "SSH server configuration and algorithm audit."),
    # --- Stage 1 (ASM) recon channels ---------------------------------------
    # The ASM run-agent drives these through `recon_plan.channels_required`.
    # M tier runs whenever its node executes; A tier is switched on by the
    # deterministic profile for the plan intensity; O tier stays available for
    # the model to pick up.  Registering the binary here is what makes an
    # installed Kali tool *visible* in /tool-inventory instead of only living
    # on PATH.
    KnownTool("asnmap", "passive_osint", ("asset_discovery", "scope_confirmation", "target_confirmation"), "low", "Organisation/ASN to CIDR expansion (M tier for deep ASM ownership)."),
    KnownTool("katana", "web_enumeration", ("web_enumeration", "asset_discovery"), "low", "Depth-bounded crawl that yields the Stage 1 endpoint/path surface (A tier for Web lane)."),
    KnownTool("naabu", "discovery", ("port_discovery", "service_enumeration"), "low", "Bounded top-ports TCP discovery for the Stage 1 service/port lane (A tier)."),
    KnownTool("shuffledns", "dns_enumeration", ("asset_discovery", "target_confirmation"), "medium", "Active subdomain bruteforce with wildcard filtering (A tier, standard/deep)."),
    KnownTool("alterx", "dns_enumeration", ("asset_discovery", "target_confirmation"), "low", "Permutation wordlist generator feeding shuffledns (A tier)."),
    KnownTool("mapcidr", "network_expansion", ("asset_discovery", "target_confirmation", "port_discovery"), "medium", "CIDR expansion with an explicit entry cap (O tier)."),
    KnownTool("uncover", "passive_osint", ("asset_discovery", "scope_confirmation"), "low", "Third-party OSINT engine search; needs a configured API key (O tier)."),
    KnownTool("urlfinder", "passive_osint", ("asset_discovery", "web_enumeration"), "low", "Passive URL/host extraction from public archives (O tier)."),
    KnownTool("tldfinder", "passive_osint", ("asset_discovery", "target_confirmation"), "low", "Related-TLD / certificate-linked domain discovery for deep plans (O tier)."),
    KnownTool("chaos", "passive_osint", ("asset_discovery", "scope_confirmation"), "low", "ProjectDiscovery Chaos public dataset lookup; needs CHAOS_KEY (O tier)."),
    KnownTool("cloudlist", "cloud_assets", ("asset_discovery", "scope_confirmation"), "medium", "Cloud asset inventory; only runs when the engagement carries cloud credentials (O tier)."),
    KnownTool("cvemap", "knowledge_lookup", ("vulnerability_hypothesis", "service_enumeration"), "low", "CVE/EPSS enrichment for an observed fingerprint or version (L3 association)."),
    KnownTool("vulnx", "vulnerability_validation", ("vulnerability_hypothesis", "validation"), "medium", "Third-party vulnerability scanner, Host-phase validation only."),
    KnownTool("interactsh-client", "oob_interaction", ("validation", "rce_confirmation"), "medium", "Out-of-band interaction listener for Host-phase verification."),
    KnownTool("proxify", "web_enumeration", ("web_enumeration",), "medium", "HTTP capture proxy for operator-directed sessions."),
    KnownTool("notify", "integration_notification", ("report",), "medium", "External notification egress channel; operator-enabled only."),
    KnownTool("dalfox", "web_validation", ("vulnerability_hypothesis", "validation"), "medium", "XSS scanning/validation backed by the dalfox adapter."),
    KnownTool("massdns", "dns_enumeration", ("asset_discovery", "target_confirmation"), "medium", "Backend resolver used by shuffledns for the Stage 1 active-subdomain channel."),
    KnownTool(
        "zaproxy",
        "web_analysis",
        ("web_enumeration", "validation"),
        "medium",
        "OWASP ZAP scanner daemon; the control plane talks to it through the ZAP REST API.",
        (
            "/home/kali/apps/zap*/usr/share/zaproxy/zap-*.jar",
            "/opt/zap*/usr/share/zaproxy/zap-*.jar",
            "/usr/share/zaproxy/zap-*.jar",
            "~/apps/zap*/usr/share/zaproxy/zap-*.jar",
        ),
    ),
    KnownTool(
        "marshalsec",
        "jndi_rce_helper",
        ("vulnerability_hypothesis", "validation", "rce_confirmation", "impact_validation"),
        "critical",
        "Local JNDI/LDAP/RMI reference helper. Use only through the registered shell/tool policy inside authorized lab scope.",
        (
            "/tmp/marshalsec/target/marshalsec-*-all.jar",
            "/tmp/marshalsec-*-all.jar",
            "/opt/marshalsec/target/marshalsec-*-all.jar",
            "~/tools/marshalsec/target/marshalsec-*-all.jar",
            "~/Desktop/marshalsec/target/marshalsec-*-all.jar",
        ),
    ),
    KnownTool(
        "rogue-jndi",
        "jndi_rce_helper",
        ("vulnerability_hypothesis", "validation", "rce_confirmation", "impact_validation"),
        "critical",
        "Local JNDI helper jar if installed. Prefer bounded listener/trigger/observer proof loops.",
        (
            "/tmp/RogueJndi*.jar",
            "/tmp/rogue-jndi*.jar",
            "/opt/RogueJndi*.jar",
            "/opt/rogue-jndi*.jar",
            "~/tools/RogueJndi*.jar",
            "~/tools/rogue-jndi*.jar",
        ),
    ),
    KnownTool(
        "jndiexploit",
        "jndi_rce_helper",
        ("vulnerability_hypothesis", "validation", "rce_confirmation", "impact_validation"),
        "critical",
        "Local JNDI helper jar if installed. Treat as exploit tooling and keep all tests inside lab scope.",
        (
            "/tmp/JNDIExploit*.jar",
            "/tmp/jndiexploit*.jar",
            "/opt/JNDIExploit*.jar",
            "/opt/jndiexploit*.jar",
            "~/tools/JNDIExploit*.jar",
            "~/tools/jndiexploit*.jar",
        ),
    ),
)


_TOOL_PATH_CACHE_TTL_SECONDS = 5.0
_tool_path_cache_lock = threading.RLock()
_tool_path_cache: dict[tuple[object, str], tuple[float, str]] = {}


REGISTRATION_TEMPLATES: dict[str, dict[str, Any]] = {
    "fscan": {
        "id": "fscan_intranet_enum",
        "binary": "fscan",
        "category": "host_surface_enumeration",
        "phases": ["target_confirmation", "port_discovery", "service_enumeration", "web_enumeration", "vulnerability_hypothesis"],
        "direct_execution_from_mode": "manual_review",
        "risk_level": "medium",
        "timeout_seconds": 900,
        "input_schema": {
            "target": "ip_or_cidr",
            "ports": "optional_port_list",
            "mode": "optional_enum_all_web_smb_ssh_rdp_winrm_mysql_mssql_postgres_redis_mongodb_ftp",
            "disable_bruteforce": "optional_boolean",
            "no_ping": "optional_boolean",
            "risk_profile": "optional_enum_recon_credential_poc_exploit_command",
            "username": "optional_string",
            "user": "optional_string_alias_for_username",
            "password": "optional_sensitive_string",
            "password_ref": "optional_secret_ref",
            "credential_id": "optional_credential_ref",
            "hash": "optional_ntlm_hash",
            "ntlm_hash": "optional_ntlm_hash",
            "bruteforce": "optional_boolean",
            "poc": "optional_boolean",
            "exploit": "optional_boolean",
            "command": "optional_target_command",
            "redis_write": "optional_boolean",
            "redis_public_key": "optional_authorized_key_path_or_value",
            "extra_args": "optional_argv_tokens",
        },
        "output_parser": "fscan_summary_parser",
        "policy": {
            "defaults": {"mode": "all"},
            "secret_next_flags": ["-pwd", "--password", "-pass", "--pass", "-hash", "--hash", "-pwdf", "--password-file"],
            "dynamic_risk": "credential_poc_exploit_command",
        },
        "notes": "Fast host/intranet enumeration for explicitly authorized IP/CIDR targets. Full fscan capability remains visible; PolicyEngine handles dynamic risk preflight and evidence remains candidate until verified.",
        "retry_strategies": ["restrict_ports", "disable_ping", "fallback_nmap"],
    },
    "feroxbuster": {
        "id": "feroxbuster_content_discovery",
        "binary": "feroxbuster",
        "category": "web_enumeration",
        "phases": ["web_enumeration"],
        "min_mode": "safe_mode",
        "risk_level": "medium",
        "timeout_seconds": 600,
        "input_schema": {
            "url": "url",
            "wordlist": "approved_wordlist",
            "rate_limit": "optional_integer",
            "depth": "optional_integer",
        },
        "output_parser": "generic_command_summary",
        "policy": {
            "defaults": {"wordlist": "/usr/share/wordlists/dirb/common.txt"},
            "command_template": ["feroxbuster", "-u", "{url}", "-w", "{wordlist}", "--silent", "--json"],
            "optional_args": {"rate_limit": ["--rate-limit", "{rate_limit}"], "depth": ["--depth", "{depth}"]},
            "path_allowlist_fields": ["wordlist"],
        },
        "notes": "Content discovery using feroxbuster. Policy constrains target URL and wordlist path.",
        "retry_strategies": ["reduce_rate", "reduce_depth", "change_wordlist"],
    },
    "xfreerdp3": {
        "id": "xfreerdp_connect_check",
        "binary": "xfreerdp3",
        "category": "windows_access",
        "phases": ["validation", "rce_confirmation"],
        "direct_execution_from_mode": "manual_review",
        "risk_level": "high",
        "timeout_seconds": 120,
        "requires_policy_decision": True,
        "input_schema": {"target": "ip", "username": "configured_username", "password_ref": "configured_secret_ref"},
        "output_parser": "generic_command_summary",
        "policy": {
            "command_template": ["xfreerdp3", "/v:{target}", "/u:{username}", "/p:{password_ref}", "/cert:ignore", "+auth-only"],
            "secret_fields": ["password_ref"],
        },
        "notes": "RDP auth/connectivity check only. Credential handling must use configured references, not leaked literals.",
    },
    "evil-winrm": {
        "id": "evil_winrm_connect_check",
        "binary": "evil-winrm",
        "category": "windows_access",
        "phases": ["validation", "rce_confirmation"],
        "direct_execution_from_mode": "manual_review",
        "risk_level": "critical",
        "timeout_seconds": 180,
        "requires_human_gate": True,
        "requires_policy_decision": True,
        "input_schema": {"target": "ip", "username": "configured_username", "password_ref": "configured_secret_ref"},
        "output_parser": "generic_command_summary",
        "policy": {
            "command_template": ["evil-winrm", "-i", "{target}", "-u", "{username}", "-p", "{password_ref}"],
            "secret_fields": ["password_ref"],
        },
        "notes": "WinRM session capability. Treat as target session/RCE-class and gate strongly.",
    },
    "msfrpcd": {
        "id": "msfrpcd_status_check",
        "binary": "msfrpcd",
        "category": "exploit_framework",
        "phases": ["vulnerability_hypothesis", "validation"],
        "min_mode": "safe_mode",
        "risk_level": "low",
        "timeout_seconds": 60,
        "input_schema": {"action": "enum_status_only"},
        "output_parser": "generic_command_summary",
        "policy": {"command_template": ["msfrpcd", "-h"]},
        "notes": "Local msfrpcd help/status check. Starting the daemon is still an operator action.",
    },
    "sqlmap": {
        "id": "sqlmap_safe_probe",
        "binary": "sqlmap",
        "category": "web_validation",
        "phases": ["validation"],
        "direct_execution_from_mode": "manual_review",
        "risk_level": "high",
        "timeout_seconds": 900,
        "requires_policy_decision": True,
        "input_schema": {
            "url": "url",
            "method": "optional_enum_GET_POST_PUT",
            "data": "optional_string",
            "cookie": "optional_string",
            "headers": "optional_string",
            "csrf_token_field": "optional_string",
            "csrf_url": "optional_url",
            "level": "optional_integer",
            "risk": "optional_integer",
            "timeout_seconds": "optional_integer",
        },
        "output_parser": "generic_command_summary",
        "policy": {
            "command_template": ["sqlmap", "-u", "{url}", "--batch", "--smart", "--level", "{level}", "--risk", "{risk}"],
            "defaults": {"level": "1", "risk": "1"},
            "optional_args": {
                "method": ["--method", "{method}"],
                "data": ["--data", "{data}"],
                "cookie": ["--cookie", "{cookie}"],
                "headers": ["--headers", "{headers}"],
                "csrf_token_field": ["--csrf-token", "{csrf_token_field}"],
                "csrf_url": ["--csrf-url", "{csrf_url}"],
                "timeout_seconds": ["--timeout", "{timeout_seconds}"],
            },
            "secret_fields": ["cookie"],
            "shell_metachar_exempt": ["data", "cookie", "headers"],
        },
        "notes": "SQL injection validation adapter. Pass method/data/cookie/headers so authenticated forms can be expressed. For a per-session CSRF form, pass csrf_token_field and csrf_url so sqlmap refreshes the token instead of replaying a stale value; high-risk options should be explicit so PolicyEngine can classify them under safe/manual/open execution.",
    },
    "wpscan": {
        "id": "wpscan_fingerprint",
        "binary": "wpscan",
        "category": "web_validation",
        "phases": ["web_enumeration", "vulnerability_hypothesis"],
        "min_mode": "safe_mode",
        "risk_level": "medium",
        "timeout_seconds": 600,
        "input_schema": {"url": "url", "enumerate": "optional_enum_safe"},
        "output_parser": "generic_command_summary",
        "policy": {
            "command_template": ["wpscan", "--url", "{url}", "--format", "json", "--no-update"],
            "optional_args": {"enumerate": ["--enumerate", "{enumerate}"]},
        },
        "notes": "WordPress fingerprint/enumeration adapter. Credential or aggressive testing should be expressed explicitly through configured credential/risk fields or a dedicated credential tool so PolicyEngine can gate it correctly.",
    },
    "hydra": {
        "id": "hydra_configured_credential_check",
        "binary": "hydra",
        "category": "credential_testing",
        "phases": ["validation"],
        "direct_execution_from_mode": "manual_review",
        "risk_level": "critical",
        "timeout_seconds": 600,
        "requires_human_gate": True,
        "requires_policy_decision": True,
        "input_schema": {"target": "ip", "service": "enum_ssh_smb_rdp_winrm_http", "username": "configured_username", "password_ref": "configured_secret_ref"},
        "output_parser": "generic_command_summary",
        "policy": {
            "command_template": ["hydra", "-l", "{username}", "-p", "{password_ref}", "{target}", "{service}", "-t", "1"],
            "secret_fields": ["password_ref"],
            "credential_test_policy": "dynamic_policy_decision",
        },
        "notes": "Credential testing adapter. The model sees the capability; configured credentials, wordlists, rate and scope should be explicit so PolicyEngine can decide safe/manual/open execution.",
    },
    "john": {
        "id": "john_offline_audit",
        "binary": "john",
        "category": "offline_analysis",
        "phases": ["validation", "report"],
        "direct_execution_from_mode": "manual_review",
        "risk_level": "high",
        "timeout_seconds": 900,
        "requires_policy_decision": True,
        "input_schema": {"hash_file": "artifact_relative_path", "wordlist": "approved_wordlist"},
        "output_parser": "generic_command_summary",
        "policy": {
            "command_template": ["john", "--wordlist={wordlist}", "{hash_file}"],
            "path_allowlist_fields": ["hash_file", "wordlist"],
        },
        "notes": "Offline lab artifact audit only. No target extraction is performed by this tool.",
    },
    "hashcat": {
        "id": "hashcat_offline_audit",
        "binary": "hashcat",
        "category": "offline_analysis",
        "phases": ["validation", "report"],
        "direct_execution_from_mode": "manual_review",
        "risk_level": "high",
        "timeout_seconds": 900,
        "requires_policy_decision": True,
        "input_schema": {"hash_mode": "integer", "hash_file": "artifact_relative_path", "wordlist": "approved_wordlist"},
        "output_parser": "generic_command_summary",
        "policy": {
            "command_template": ["hashcat", "-m", "{hash_mode}", "{hash_file}", "{wordlist}", "--status", "--status-json"],
            "path_allowlist_fields": ["hash_file", "wordlist"],
        },
        "notes": "Offline lab artifact audit only. No target extraction is performed by this tool.",
    },
}


def discover_known_tools(registry: ToolRegistry | None = None, *, include_hidden: bool = False) -> dict[str, Any]:
    registered_by_binary: dict[str, list[str]] = {}
    registered_ids: set[str] = set()
    if registry is not None:
        for tool in registry.list(include_hidden=include_hidden):
            registered_by_binary.setdefault(tool.binary, []).append(tool.id)
            registered_ids.add(tool.id)

    rows = []
    for known in KNOWN_KALI_TOOLS:
        path = _known_tool_path(known)
        registered_tool_ids = sorted(registered_by_binary.get(known.binary, []))
        rows.append(
            {
                **asdict(known),
                "phases": list(known.phases),
                "available": bool(path),
                "path": path,
                "registered": bool(registered_tool_ids),
                "registered_tool_ids": registered_tool_ids,
                "registration_template": REGISTRATION_TEMPLATES.get(known.binary, {}),
                "adapter_status": "ready" if registered_tool_ids else "needs_registry_adapter",
            }
        )

    return {
        "known_tool_count": len(rows),
        "available_count": sum(1 for row in rows if row["available"]),
        "registered_count": sum(1 for row in rows if row["registered"]),
        "registered_tool_ids": sorted(registered_ids),
        "tools": rows,
    }


def _known_tool_path(known: KnownTool) -> str:
    cache_key = (known, _augmented_path_env())
    now = time.monotonic()
    with _tool_path_cache_lock:
        cached = _tool_path_cache.get(cache_key)
        if cached is not None and now - cached[0] <= _TOOL_PATH_CACHE_TTL_SECONDS:
            return cached[1]

    binary_path = resolve_binary_path(known.binary)
    if binary_path:
        resolved = binary_path
    else:
        resolved = ""
        for pattern in known.path_globs:
            matches = sorted(_glob_existing_paths(pattern))
            if matches:
                resolved = str(matches[0])
                break
    with _tool_path_cache_lock:
        _tool_path_cache[cache_key] = (now, resolved)
    return resolved


def resolve_binary_path(binary: str) -> str:
    """Resolve a binary once per short inventory window.

    Windows PATH lookup is comparatively expensive, and one product status
    request may inspect the same binary through the known-tool, registry and
    stage-specific views. A short cache keeps those views consistent while
    still allowing hot-installed Kali tools to appear quickly.
    """

    search_path = _augmented_path_env()
    cache_key = (("binary", binary), search_path)
    now = time.monotonic()
    with _tool_path_cache_lock:
        cached = _tool_path_cache.get(cache_key)
        if cached is not None and now - cached[0] <= _TOOL_PATH_CACHE_TTL_SECONDS:
            return cached[1]
    try:
        resolved = shutil.which(binary, path=search_path) or ""
    except TypeError:
        # Some tests and third-party callers monkeypatch shutil.which with a
        # positional-only fake; fall back to the default PATH in that case.
        resolved = shutil.which(binary) or ""
    with _tool_path_cache_lock:
        _tool_path_cache[cache_key] = (now, resolved)
    return resolved


def _augmented_path_env() -> str:
    """Return PATH with user-level Kali tool dirs appended for lookups.

    ProjectDiscovery and pipx tools commonly install into
    ``~/.local/bin`` and ``~/go/bin``; the control-plane process may not have
    those directories in its own PATH, which caused installed tools (fscan,
    rustscan, arjun, tlsx, ...) to report missing.  The lookup path is derived
    from ``$HOME`` and only used for resolution, not written into the
    environment.
    """

    home = Path.home()
    user_bins = [str(home / ".local" / "bin"), str(home / "go" / "bin")]
    current = os.environ.get("PATH", "")
    return os.pathsep.join([*user_bins, current]) if current else os.pathsep.join(user_bins)


def clear_tool_discovery_cache() -> None:
    """Force the next inventory request to re-check PATH and helper globs."""

    with _tool_path_cache_lock:
        _tool_path_cache.clear()


def _glob_existing_paths(pattern: str, *, max_matches: int = 8) -> list[Path]:
    expanded = str(Path(pattern).expanduser())
    recursive = "**" in expanded
    results: list[Path] = []
    for raw in glob.iglob(expanded, recursive=recursive):
        path = Path(raw).expanduser()
        if path.exists():
            results.append(path)
            if len(results) >= max_matches:
                break
    return results


def registration_templates_for_available_tools(
    registry: ToolRegistry | None = None,
    *,
    include_registered: bool = False,
    require_available: bool = True,
    include_hidden: bool = False,
) -> list[dict[str, Any]]:
    inventory = discover_known_tools(registry, include_hidden=include_hidden)
    templates: list[dict[str, Any]] = []
    for row in inventory["tools"]:
        if require_available and not row["available"]:
            continue
        if row["registered"] and not include_registered:
            continue
        template = row.get("registration_template")
        if isinstance(template, dict) and template:
            templates.append(
                {
                    "binary": row["binary"],
                    "path": row["path"],
                    "available": row["available"],
                    "registered": row["registered"],
                    "registered_tool_ids": row["registered_tool_ids"],
                    "template": template,
                }
            )
    return templates


def template_for_binary(binary: str) -> dict[str, Any] | None:
    template = REGISTRATION_TEMPLATES.get(Path(binary).name)
    return dict(template) if template else None


def compact_tool_inventory(registry: ToolRegistry, *, max_unregistered: int = 12) -> dict[str, Any]:
    inventory = discover_known_tools(registry)
    available_unregistered = [
        {
            "binary": row["binary"],
            "category": row["category"],
            "risk_level": row["risk_level"],
            "phases": row["phases"],
            "notes": row["notes"],
            "path": row.get("path") or "",
        }
        for row in inventory["tools"]
        if row["available"] and not row["registered"]
    ][:max_unregistered]
    specialized_helpers = [
        {
            "binary": row["binary"],
            "category": row["category"],
            "risk_level": row["risk_level"],
            "phases": row["phases"],
            "notes": row["notes"],
            "path": row.get("path") or "",
            "use_through": "kali_bash_exec/local_shell_command with listener-trigger-observer proof loop",
        }
        for row in inventory["tools"]
        if row["available"] and row["category"] in {"jndi_rce_helper", "runtime_or_build"}
    ][:8]
    return {
        "kind": "kali_tool_inventory_v1",
        "available_count": inventory["available_count"],
        "registered_count": inventory["registered_count"],
        "available_unregistered": available_unregistered,
        "available_specialized_helpers": specialized_helpers,
        "guidance": (
            "The model may reason about available_unregistered tools, but cannot call them until a registry entry, "
            "adapter, parser, and policy metadata are added. Specialized helper paths may still be used through "
            "registered Kali shell tools when current mode, policy, and scope allow custom proof loops."
        ),
    }
