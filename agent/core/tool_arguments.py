from __future__ import annotations

from copy import deepcopy
import re
from typing import Any

from agent.core.models import ToolSpec


COMMON_DISCOVERY_WORDLIST = "/usr/share/wordlists/dirb/common.txt"


def normalize_tool_arguments(tool: ToolSpec, arguments: dict[str, Any]) -> dict[str, Any]:
    """Normalize common LLM argument variants before policy and execution.

    The model is expected to choose tools dynamically, but it will often use
    semantically correct aliases such as target/base_url/url, ports as a comma
    string, or full_ports instead of full_tcp. This layer repairs those small
    interface mismatches while leaving scope, mode, and dangerous-value checks
    to PolicyEngine and ToolExecutor.
    """

    args = deepcopy(arguments)
    args = _apply_policy_defaults(tool, args)
    if "timeout" in args and "timeout_seconds" not in args:
        args["timeout_seconds"] = args["timeout"]
    _normalize_common_lists(args)
    _normalize_common_url_fields(tool, args)
    _normalize_common_target_fields(tool, args)

    if tool.id == "nmap_scan":
        _normalize_nmap_scan_args(args)
    elif tool.id == "nmap_service_scan":
        _normalize_ports(args)
    elif tool.id == "httpx_probe":
        _normalize_httpx_args(args)
    elif tool.id == "ffuf_content_discovery":
        _normalize_ffuf_args(args)
    elif tool.id in {"gobuster_content_discovery", "feroxbuster_content_discovery"}:
        _normalize_content_discovery_args(args)
    elif tool.id in {"curl_http_probe", "whatweb_fingerprint", "nikto_web_scan", "sqlmap_safe_probe", "wpscan_fingerprint"}:
        _normalize_url_tool_args(args)
        if tool.id == "curl_http_probe" and "credential_id" in args and "service" not in args:
            args["service"] = "https" if str(args.get("url") or "").lower().startswith("https://") else "http"
    elif tool.id in {"nuclei_fingerprint", "nuclei_safe_templates"}:
        _normalize_nuclei_args(args)
    elif tool.id in {"smbclient_enum", "enum4linux_ng", "netexec_protocol_enum", "xfreerdp_connect_check", "evil_winrm_connect_check", "target_shell_command"}:
        if tool.id == "target_shell_command":
            _infer_target_from_command(args)
        _normalize_target_only_args(args)
        if tool.id in {"evil_winrm_connect_check", "target_shell_command"}:
            _normalize_shell_tool_args(tool.id, args)
    elif tool.id == "activemq_openwire_command_probe":
        _normalize_activemq_openwire_command_probe_args(args)
    elif tool.id in {"local_shell_command", "kali_bash_exec", "kali_bash_status", "kali_bash_kill"}:
        _normalize_shell_tool_args(tool.id, args)
    elif tool.id in {"metasploit_check", "metasploit_exploit", "metasploit_module_run"}:
        _normalize_metasploit_target_args(tool.id, args)
    elif tool.id == "metasploit_module_search":
        _normalize_metasploit_search_args(args)
    elif tool.id == "metasploit_console_rpc":
        _normalize_commands(args)
    elif tool.id in {"masscan_fast_ports", "fscan_intranet_enum"}:
        _normalize_ports(args)
    elif tool.id == "hydra_configured_credential_check":
        _normalize_target_only_args(args)
        if "protocol" in args and "service" not in args:
            args["service"] = args["protocol"]

    return args


def _apply_policy_defaults(tool: ToolSpec, args: dict[str, Any]) -> dict[str, Any]:
    defaults = tool.policy.get("defaults") or {}
    if not isinstance(defaults, dict):
        return args
    merged = {str(key): value for key, value in defaults.items()}
    merged.update(args)
    return merged


def _normalize_common_lists(args: dict[str, Any]) -> None:
    for key in ("ports", "scripts", "tags", "severity_allowlist", "urls_or_hosts", "commands", "argv"):
        if key in args:
            args[key] = _listify(args[key])


def _normalize_common_url_fields(tool: ToolSpec, args: dict[str, Any]) -> None:
    if "base_url" in args and "url" not in args:
        args["url"] = args["base_url"]
    if "uri" in args and "url" not in args:
        args["url"] = args["uri"]
    if "endpoint" in args and "url" not in args:
        args["url"] = args["endpoint"]
    if tool.id in {
        "curl_http_probe",
        "whatweb_fingerprint",
        "nikto_web_scan",
        "ffuf_content_discovery",
        "gobuster_content_discovery",
        "feroxbuster_content_discovery",
        "sqlmap_safe_probe",
        "wpscan_fingerprint",
    } and "target" in args and "url" not in args:
        args["url"] = args["target"]


def _normalize_common_target_fields(tool: ToolSpec, args: dict[str, Any]) -> None:
    if "host" in args and "target" not in args:
        args["target"] = args["host"]
    if "ip" in args and "target" not in args:
        args["target"] = args["ip"]
    if "rhosts" in args and "target" not in args and tool.id not in {"metasploit_module_run"}:
        args["target"] = args["rhosts"]


def _normalize_nmap_scan_args(args: dict[str, Any]) -> None:
    if "profile" in args and "scan_profile" not in args:
        args["scan_profile"] = args["profile"]
    if "scan_type" in args and "scan_profile" not in args:
        args["scan_profile"] = args["scan_type"]
    if "all_ports" in args and "scan_profile" not in args:
        args["scan_profile"] = "full_tcp" if _truthy(args["all_ports"]) else "top_ports"
    if "full_ports" in args and "scan_profile" not in args:
        args["scan_profile"] = "full_tcp" if _truthy(args["full_ports"]) else "top_ports"
    if "vuln" in args and "scan_profile" not in args:
        args["scan_profile"] = "targeted_scripts" if _truthy(args["vuln"]) else "safe_scripts"
    if "safe_nse" in args and "scan_profile" not in args:
        args["scan_profile"] = "safe_scripts"
    if not args.get("scan_profile"):
        args["scan_profile"] = "service_version" if args.get("ports") else "full_tcp"
    args["scan_profile"] = _canonical_nmap_profile(args.get("scan_profile"))
    _normalize_ports(args)


def _normalize_httpx_args(args: dict[str, Any]) -> None:
    if "urls" in args and "urls_or_hosts" not in args:
        args["urls_or_hosts"] = args["urls"]
    if "hosts" in args and "urls_or_hosts" not in args:
        args["urls_or_hosts"] = args["hosts"]
    if "url" in args and "urls_or_hosts" not in args:
        args["urls_or_hosts"] = args["url"]
    if "target" in args and "urls_or_hosts" not in args:
        args["urls_or_hosts"] = args["target"]
    if "urls_or_hosts" in args:
        args["urls_or_hosts"] = _listify(args["urls_or_hosts"])
    if isinstance(args.get("probes"), list):
        args["probes"] = " ".join(str(item) for item in args["probes"])


def _normalize_ffuf_args(args: dict[str, Any]) -> None:
    _normalize_content_discovery_args(args)
    if "url" in args and "url_template" not in args:
        url = str(args["url"]).rstrip("/")
        args["url_template"] = url if "FUZZ" in url else f"{url}/FUZZ"


def _normalize_content_discovery_args(args: dict[str, Any]) -> None:
    _normalize_url_tool_args(args)
    if not args.get("wordlist"):
        args["wordlist"] = COMMON_DISCOVERY_WORDLIST


def _normalize_url_tool_args(args: dict[str, Any]) -> None:
    if "url" in args:
        args["url"] = _stringify(args["url"])


def _normalize_nuclei_args(args: dict[str, Any]) -> None:
    if "url" in args and "target" not in args:
        args["target"] = args["url"]
    if "base_url" in args and "target" not in args:
        args["target"] = args["base_url"]
    for key in ("severity_allowlist", "tags"):
        if key in args:
            args[key] = _listify(args[key])


def _normalize_target_only_args(args: dict[str, Any]) -> None:
    if "target" in args:
        args["target"] = _stringify(args["target"])


def _normalize_shell_tool_args(tool_id: str, args: dict[str, Any]) -> None:
    if "cmd" in args and "command" not in args:
        args["command"] = args["cmd"]
    if "shell_command" in args and "command" not in args:
        args["command"] = args["shell_command"]
    if "session" in args and "session_id" not in args:
        args["session_id"] = args["session"]
    if "workdir" in args and "cwd" not in args:
        args["cwd"] = args["workdir"]
    if "working_dir" in args and "cwd" not in args:
        args["cwd"] = args["working_dir"]
    if "background_job" in args and "background" not in args:
        args["background"] = args["background_job"]
    if "job" in args and "job_id" not in args:
        args["job_id"] = args["job"]
    if tool_id == "kali_bash_exec" and "timeout" in args and "timeout_seconds" not in args:
        args["timeout_seconds"] = args["timeout"]
    if tool_id == "kali_bash_exec":
        command = str(args.get("command") or "")
        if _looks_like_unmanaged_background_command(command) and "background" not in args:
            args["background"] = True
            args["command"] = _strip_trailing_background_operator(command)
            args.setdefault("session_id", "background")
        _normalize_kali_bash_timeout(args, command)


def _infer_target_from_command(args: dict[str, Any]) -> None:
    if args.get("target"):
        return
    command = str(args.get("command") or args.get("cmd") or args.get("shell_command") or "")
    if not command:
        return
    match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", command)
    if match:
        args["target"] = match.group(0)
        return
    # Common host argument shapes from Kali tools, e.g. --target host,
    # -t host, RHOSTS=host.  Keep this conservative so scope checks still
    # decide whether the inferred target is allowed.
    host_match = re.search(
        r"(?:--?(?:target|host|rhost|rhosts|server)\s+|(?:RHOSTS?|TARGET|HOST)=)(?P<host>[A-Za-z0-9_.-]+)",
        command,
        re.IGNORECASE,
    )
    if host_match:
        host = host_match.group("host").strip().strip("'\"")
        if host and not host.startswith("-"):
            args["target"] = host


def _looks_like_unmanaged_background_command(command: str) -> bool:
    text = str(command or "").strip()
    if not text.endswith("&"):
        return False
    lowered = text.lower()
    listener_tokens = (
        "nc ",
        "ncat ",
        "netcat ",
        "socat ",
        "python -m http.server",
        "python3 -m http.server",
        "ruby -run -e httpd",
        "php -s ",
        "msfconsole ",
    )
    return any(token in lowered for token in listener_tokens)


def _strip_trailing_background_operator(command: str) -> str:
    text = str(command or "").rstrip()
    if text.endswith("&"):
        text = text[:-1].rstrip()
    return text


def _normalize_kali_bash_timeout(args: dict[str, Any], command: str) -> None:
    lowered = str(command or "").lower()
    requested = _int_or_none(args.get("timeout_seconds"))
    if requested is None:
        return
    min_timeout = 0
    if any(token in lowered for token in ("git clone", "pip install", "apt install", "apt-get install", "gem install", "go install", "cargo install")):
        min_timeout = 120
    elif any(token in lowered for token in ("python ", "python3 ", ".py", "ruby ", "perl ", "bash ", "sh ")):
        min_timeout = 45
    if min_timeout and requested < min_timeout:
        args["timeout_seconds"] = min_timeout


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _normalize_metasploit_target_args(tool_id: str, args: dict[str, Any]) -> None:
    if "rhost" in args and "target" not in args and "rhosts" not in args:
        args["target"] = args["rhost"]
    if "rhosts" in args and "target" not in args:
        args["target"] = args["rhosts"]
    if "target" in args and "rhosts" not in args and tool_id == "metasploit_module_run":
        args["rhosts"] = args["target"]
    if tool_id == "metasploit_exploit":
        _normalize_metasploit_exploit_options(args)
    if tool_id == "metasploit_module_run":
        _normalize_metasploit_run_action(args)
        _normalize_metasploit_module_run_options(args)


def _normalize_metasploit_run_action(args: dict[str, Any]) -> None:
    value = str(args.get("run_action") or "").strip().lower()
    if not value:
        return
    aliases = {
        "exploit": "run",
        "execute": "run",
        "launch": "run",
        "run_module": "run",
        "go": "run",
        "validate": "check",
        "verify": "check",
    }
    args["run_action"] = aliases.get(value, value)


def _normalize_metasploit_module_run_options(args: dict[str, Any]) -> None:
    options = args.get("options")
    if not isinstance(options, dict):
        options = {}
    else:
        options = dict(options)
    extra_options = args.get("extra_options")
    if isinstance(extra_options, dict):
        options.update(extra_options)
    option_aliases = {
        "payload": "PAYLOAD",
        "lhost": "LHOST",
        "lport": "LPORT",
        "srvhost": "SRVHOST",
        "srvport": "SRVPORT",
        "cmd": "CMD",
        "command": "CMD",
    }
    for key, option_name in option_aliases.items():
        if key in args and option_name not in options:
            options[option_name] = args[key]
    if options:
        target = str(args.get("target") or args.get("rhosts") or "").strip()
        _protect_metasploit_target_options(options, target=target)
        payload = str(options.get("PAYLOAD") or args.get("payload") or "").strip()
        _normalize_metasploit_payload_options(options, payload=payload, args=args)
        args["options"] = options


def _normalize_metasploit_exploit_options(args: dict[str, Any]) -> None:
    action = str(args.get("action") or "").strip().lower()
    if not action:
        args.pop("action", None)
    elif action in {"run", "execute", "launch", "go"}:
        args["action"] = "exploit"
    extra_options = args.get("extra_options")
    if not isinstance(extra_options, dict):
        extra_options = {}
    else:
        extra_options = dict(extra_options)
    option_aliases = {
        "srvhost": "SRVHOST",
        "srvport": "SRVPORT",
        "lhost": "LHOST",
        "lport": "LPORT",
        "cmd": "CMD",
        "command": "CMD",
    }
    for key, option_name in option_aliases.items():
        if key in args and option_name not in extra_options:
            extra_options[option_name] = args[key]
    target = str(args.get("target") or args.get("rhosts") or "").strip()
    _protect_metasploit_target_options(extra_options, target=target)
    payload = str(args.get("payload") or extra_options.get("PAYLOAD") or "").strip()
    _normalize_metasploit_payload_options(extra_options, payload=payload, args=args)
    if extra_options:
        args["extra_options"] = extra_options


def _protect_metasploit_target_options(options: dict[str, Any], *, target: str) -> None:
    for key in list(options.keys()):
        normalized = str(key).strip().upper()
        if normalized in {"RHOST", "RHOSTS"}:
            value = str(options.get(key) or "").strip()
            if not value or value in {"0.0.0.0", "::", "localhost", "127.0.0.1"} or (target and value != target):
                options.pop(key, None)


def _normalize_metasploit_payload_options(options: dict[str, Any], *, payload: str, args: dict[str, Any]) -> None:
    payload_lower = str(payload or "").lower()
    if payload_lower and "/bind_" in payload_lower:
        args.pop("lhost", None)
        for key in list(options.keys()):
            if str(key).strip().upper() in {"LHOST", "LHOSTS"}:
                options.pop(key, None)
    if payload_lower in {"cmd/windows/generic", "cmd/unix/generic"}:
        args.pop("lhost", None)
        args.pop("lport", None)
        for key in list(options.keys()):
            if str(key).strip().upper() in {"LHOST", "LPORT", "LHOSTS"}:
                options.pop(key, None)


def _normalize_metasploit_search_args(args: dict[str, Any]) -> None:
    if "query" in args:
        return
    parts = [
        str(args.get(key) or "").strip()
        for key in ("cve", "service", "product", "version", "module", "name", "title", "keyword")
        if args.get(key)
    ]
    if parts:
        args["query"] = " ".join(parts)


def _normalize_activemq_openwire_command_probe_args(args: dict[str, Any]) -> None:
    if "target" in args and "rhost" not in args:
        args["rhost"] = args["target"]
    if "host" in args and "rhost" not in args:
        args["rhost"] = args["host"]
    if "ip" in args and "rhost" not in args:
        args["rhost"] = args["ip"]
    if "callback_host" in args and "lhost" not in args:
        args["lhost"] = args["callback_host"]
    if "kali_host" in args and "lhost" not in args:
        args["lhost"] = args["kali_host"]
    if "local_host" in args and "lhost" not in args:
        args["lhost"] = args["local_host"]
    if "command" in args and "cmd" not in args:
        args["cmd"] = args["command"]
    if "port" in args and "rport" not in args:
        args["rport"] = args["port"]
    if "srvport" in args and "http_port" not in args:
        args["http_port"] = args["srvport"]
    if "http_server_port" in args and "http_port" not in args:
        args["http_port"] = args["http_server_port"]
    if "timeout" in args and "wait_seconds" not in args:
        args["wait_seconds"] = args["timeout"]
    if "impact_ports" in args and "impact_check_ports" not in args:
        args["impact_check_ports"] = args["impact_ports"]
    if "impact_check_ports" in args:
        args["impact_check_ports"] = _listify(args["impact_check_ports"])


def _normalize_commands(args: dict[str, Any]) -> None:
    if "command" in args and "commands" not in args:
        args["commands"] = args["command"]
    if "commands" in args:
        args["commands"] = _listify(args["commands"])


def _normalize_ports(args: dict[str, Any]) -> None:
    if "port" in args and "ports" not in args:
        args["ports"] = args["port"]
    if "rport" in args and "ports" not in args and not args.get("ports"):
        args["ports"] = args["rport"]
    if "ports" in args:
        args["ports"] = _listify(args["ports"])


def _listify(value: Any) -> list[Any]:
    if value in (None, ""):
        return []
    if isinstance(value, (list, tuple, set)):
        return [item for item in value if item not in (None, "")]
    text = str(value).strip()
    if not text:
        return []
    if "," in text:
        return [part.strip() for part in text.split(",") if part.strip()]
    return [text]


def _stringify(value: Any) -> str:
    if isinstance(value, (list, tuple, set)):
        items = [str(item).strip() for item in value if str(item).strip()]
        return items[0] if items else ""
    return str(value).strip()


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "true", "yes", "on", "all", "full"}


def _canonical_nmap_profile(value: Any) -> str:
    profile = str(value or "").strip().lower().replace("-", "_")
    aliases = {
        "full": "full_tcp",
        "full_ports": "full_tcp",
        "all_ports": "full_tcp",
        "full_tcp_ports": "full_tcp",
        "version": "service_version",
        "service_detection": "service_version",
        "safe_script": "safe_scripts",
        "safe_nse": "safe_scripts",
        "script_safe": "safe_scripts",
        "targeted": "targeted_scripts",
        "targeted_script": "targeted_scripts",
        "vuln_scripts": "targeted_scripts",
        "vuln": "targeted_scripts",
        "ping": "host_discovery",
        "ping_sweep": "host_discovery",
    }
    return aliases.get(profile, profile)
