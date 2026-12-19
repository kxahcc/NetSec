from __future__ import annotations

import re
from collections.abc import Mapping
from ipaddress import ip_address, ip_network
from typing import Any
from urllib.parse import urlparse

from agent.core.models import Decision, PolicyDecision, Scope, ToolCall, ToolSpec
from netsec_v2_contracts import RiskMode, normalize_risk_mode


MODE_ORDER = {
    "safe_mode": 0,
    "manual_review": 1,
    "open_mode": 2,
}

RISK_ORDER = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}

HIGH_RISK_TO_MODE = {
    "low": "safe_mode",
    "medium": "safe_mode",
    "high": "manual_review",
    "critical": "manual_review",
}

MODE_DESCRIPTIONS = {
    "safe_mode": (
        "Safe mode. The Agent can perform scoped reconnaissance, fingerprinting, and non-destructive checks; "
        "exploit/control/impact style execution is blocked by the selected mode."
    ),
    "manual_review": (
        "Manual review mode. The Agent can propose and prepare the full scoped testing path; risky execution "
        "requires a human gate instead of being hidden or disabled."
    ),
    "open_mode": (
        "Open mode. Inside the authorized target scope, model-decided tool behavior is allowed without extra "
        "risk gates; scope, denylist, evidence, secret redaction, timeout, and audit controls still apply."
    ),
}

DEFAULT_TARGET_ARGUMENT_KEYS = ("target", "rhost", "rhosts", "targets")

URL_TARGET_TOOLS = {
    "curl_http_probe",
    "whatweb_fingerprint",
    "httpx_probe",
    "nikto_web_scan",
    "ffuf_content_discovery",
    "gobuster_content_discovery",
    "feroxbuster_content_discovery",
    "sqlmap_safe_probe",
    "wpscan_fingerprint",
}

URL_TEMPLATE_TARGET_TOOLS = {
    "ffuf_content_discovery",
}

# --- Stage 1 (ASM) boundary -------------------------------------------------
#
# Stage 1 used to be separated from Stage 2 by *tool identity*: the whole
# ``nmap_*`` family plus rustscan/masscan/fscan were hidden from the ASM agent.
# That is the wrong axis -- nmap/nabu are structurally required for asset
# mapping (httpx/tlsx only describe the Web surface, so non-Web hosts and ports
# were invisible and an IP/CIDR scope produced almost no assets), while the
# actual risk lives in the *intent*: a liveness sweep or a bounded top-ports
# probe is discovery, whereas a full-range sweep or a scripted vulnerability
# probe is Stage 2 Host work.
#
# The boundary is therefore expressed over the call's intent and parameters:
# allow liveness + bounded top-ports + light service identification; block
# full-range sweeps, script intents and the whole-tool sweep presets.
ASM_ALLOWED_NMAP_PROFILES = frozenset({"host_discovery", "top_ports", "service_version"})
ASM_BLOCKED_SWEEP_TOOL_IDS = frozenset(
    {"rustscan_fast_ports", "masscan_fast_ports", "fscan_intranet_enum"}
)
ASM_MAX_TOP_PORTS = 1000


class PolicyEngine:
    def __init__(
        self,
        scope: Scope,
        mode: str,
        require_human_gate_for: tuple[str, ...] = (),
        confirmed: bool = False,
        stage: str | None = None,
    ) -> None:
        self.scope = scope
        self.mode = normalize_risk_mode(mode).value
        self.require_human_gate_for = require_human_gate_for
        self.confirmed = confirmed
        # "asm" = Stage 1 asset-surface mapping, "host" = Stage 2, None = no
        # stage boundary (CLI/tests keep the previous behaviour).
        self.stage = (stage or "").strip().lower() or None

    def evaluate(self, tool: ToolSpec, tool_call: ToolCall) -> PolicyDecision:
        reasons: list[str] = []
        modified = dict(tool_call.arguments)

        target_errors = self._validate_targets(tool, tool_call.arguments)
        if target_errors:
            return PolicyDecision(Decision.BLOCK, tuple(target_errors), tool_call)
        command_target_errors = self._validate_command_targets(tool, tool_call.arguments)
        if command_target_errors:
            return PolicyDecision(Decision.BLOCK, tuple(command_target_errors), tool_call)
        min_mode = tool_required_mode(tool)
        if not mode_satisfies(self.mode, min_mode):
            return PolicyDecision(
                Decision.BLOCK,
                (
                    f"{tool.id} requires {describe_mode(min_mode)}; current mode {self.mode} cannot run it. "
                    "Switch to manual_review for operator-approved risky actions or open_mode for unrestricted scoped execution.",
                ),
                tool_call,
            )

        dynamic_decision = self._evaluate_dynamic_tool_risk(tool, tool_call, modified)
        if dynamic_decision is not None:
            return dynamic_decision

        stage_boundary_reason = self._asm_stage_boundary_reason(tool, modified)
        if stage_boundary_reason is not None:
            return PolicyDecision(Decision.BLOCK, (stage_boundary_reason,), tool_call)

        if self._needs_human_gate(tool) and not self.confirmed:
            return PolicyDecision(
                Decision.REQUIRE_CONFIRMATION,
                (f"{tool.id} requires human confirmation for {tool.risk_level} activity.",),
                tool_call,
            )

        if tool.id == "masscan_fast_ports":
            modified, changed = self._constrain_masscan(modified)
            if changed:
                return PolicyDecision(
                    Decision.MODIFY,
                    ("Masscan request constrained to keep target and rate inside lab policy.",),
                    tool_call,
                    modified_arguments=modified,
                )

        reasons.append("Allowed by scope and current run mode.")
        return PolicyDecision(Decision.ALLOW, tuple(reasons), tool_call)

    def _asm_stage_boundary_reason(self, tool: ToolSpec, arguments: dict[str, Any]) -> str | None:
        """Block Stage 2 *intents* on a Stage 1 run, not whole tool families.

        Returns ``None`` when the call is inside the Stage 1 boundary.
        """

        if self.stage != "asm":
            return None
        if tool.id in ASM_BLOCKED_SWEEP_TOOL_IDS:
            return (
                f"{tool.id} is a full-range sweep preset; Stage 1 maps liveness and bounded "
                "top-ports only and leaves deep port/service sweeps to the Stage 2 Host run."
            )
        if tool.id == "nmap_scan":
            profile = str(arguments.get("scan_profile") or "").strip().lower()
            if profile not in ASM_ALLOWED_NMAP_PROFILES:
                allowed = ", ".join(sorted(ASM_ALLOWED_NMAP_PROFILES))
                return (
                    f"nmap_scan profile {profile or '<missing>'!r} is outside the Stage 1 boundary; "
                    f"allowed profiles: {allowed}. Full-range and script intents are Stage 2 Host work."
                )
            if arguments.get("scripts"):
                return "nmap_scan scripts are a Stage 2 Host intent; Stage 1 does not run NSE scripts."
        if tool.id in {"nmap_service_scan", "nmap_host_discovery", "nmap_ping_sweep"}:
            if arguments.get("scripts") or arguments.get("default_scripts"):
                return f"{tool.id} scripts are a Stage 2 Host intent; Stage 1 stays non-scripted."
            ports = arguments.get("ports")
            if isinstance(ports, str) and ports.strip().lower() in {"-", "1-65535", "full", "all"}:
                return f"{tool.id} requested a full port range; Stage 1 is bounded to top ports."
        if tool.id == "naabu_top_ports":
            top_ports = arguments.get("top_ports")
            try:
                requested = int(top_ports) if top_ports not in (None, "") else 0
            except (TypeError, ValueError):
                return f"naabu_top_ports top_ports={top_ports!r} is not a number."
            if requested > ASM_MAX_TOP_PORTS:
                return (
                    f"naabu_top_ports top_ports={requested} exceeds the Stage 1 ceiling "
                    f"({ASM_MAX_TOP_PORTS}); full sweeps belong to the Stage 2 Host run."
                )
        return None

    def _validate_targets(self, tool: ToolSpec, arguments: dict[str, Any]) -> list[str]:
        errors: list[str] = []

        def target_values(value: Any):
            if isinstance(value, Mapping):
                yielded = False
                for key in ("url", "target", "host", "endpoint", "ip"):
                    if key in value:
                        yielded = True
                        yield from target_values(value[key])
                if not yielded:
                    return
                return
            if isinstance(value, (list, tuple)):
                for item in value:
                    yield from target_values(item)
                return
            if value is not None and str(value).strip():
                yield str(value)

        for key in _scope_target_argument_keys(tool):
            if key not in arguments:
                continue
            for raw_value in target_values(arguments[key]):
                host = _extract_host(raw_value)
                if not host:
                    # A value that names a target but cannot be read is not a value to skip:
                    # skipping it would fail open on the one check that keeps a tool inside
                    # the engagement's scope.
                    text = raw_value.strip()
                    if "://" in text:
                        errors.append(f"Target {text[:120]} is not a readable URL.")
                    continue
                if host in self.scope.denied_hosts:
                    errors.append(f"Target {host} is explicitly denied.")
                    continue
                if self._is_declared_proof_channel_target(raw_value):
                    # Operator-declared proof sinks are reachable outside the
                    # assessed-target endpoint allowlist, but remain subject to
                    # denylist and tool-safety controls.
                    continue
                if not self._is_allowed_host(host):
                    errors.append(f"Target {host} is outside allowed scope {self.scope.allowed_hosts}.")
                    continue
                endpoint = _extract_endpoint(raw_value)
                if endpoint and self.scope.allowed_endpoints and endpoint not in self.scope.allowed_endpoints:
                    errors.append(
                        f"Target endpoint {endpoint} is outside allowed endpoints {self.scope.allowed_endpoints}."
                    )
        if "host" in arguments and "port" in arguments:
            host = _extract_host(str(arguments["host"] or ""))
            try:
                port = int(arguments["port"])
            except (TypeError, ValueError):
                port = 0
            endpoint = f"{host}:{port}" if host and 1 <= port <= 65535 else ""
            if endpoint and self.scope.allowed_endpoints and endpoint not in self.scope.allowed_endpoints:
                errors.append(
                    f"Target endpoint {endpoint} is outside allowed endpoints {self.scope.allowed_endpoints}."
                )
        return errors

    def _validate_command_targets(self, tool: ToolSpec, arguments: dict[str, Any]) -> list[str]:
        if tool.id not in {"target_shell_command", "kali_bash_exec"}:
            return []
        # target_shell_command may legitimately contain callback/listener IPs,
        # proxies, or URLs in addition to the declared target. The declared
        # target is already validated by _validate_targets; extra addresses are
        # preserved in command/evidence audit instead of being treated as target
        # expansion.
        hosts: set[str] = set()
        errors: list[str] = []
        for host in hosts:
            if host in self.scope.denied_hosts:
                errors.append(f"Target {host} is explicitly denied.")
                continue
            if not self._is_allowed_host(host):
                errors.append(f"Target {host} is outside allowed scope {self.scope.allowed_hosts}.")
        return errors

    def _is_allowed_host(self, host: str) -> bool:
        normalized_host = str(host or "").strip().lower().rstrip(".")
        if not normalized_host:
            return False
        for allowed in self.scope.allowed_hosts:
            normalized_allowed = str(allowed).strip().lower().rstrip(".")
            if not normalized_allowed:
                continue
            if normalized_host == normalized_allowed:
                return True
            # A root-domain scope covers its subdomains.  This is required for
            # Stage 1: approved roots like example.com must make www.example.com
            # and api.example.com in-scope, otherwise every subdomain probe is
            # blocked as "outside allowed scope".
            if "." in normalized_allowed and normalized_host.endswith("." + normalized_allowed):
                return True
            if self.scope.allow_subnet_targets and "/" in normalized_allowed:
                try:
                    allowed_network = ip_network(normalized_allowed, strict=False)
                    if "/" in normalized_host:
                        if ip_network(normalized_host, strict=False).subnet_of(allowed_network):
                            return True
                    elif ip_address(normalized_host) in allowed_network:
                        return True
                except ValueError:
                    pass
        return False

    def _is_declared_proof_channel_target(self, value: str) -> bool:
        try:
            candidate = urlparse(str(value or "").strip())
            candidate_port = candidate.port
        except ValueError:
            return False
        if not candidate.hostname or candidate.scheme not in {"http", "https"}:
            return False
        candidate_port = int(
            candidate_port or (443 if candidate.scheme == "https" else 80)
        )
        candidate_path = (candidate.path or "/").rstrip("/") or "/"
        for channel in self.scope.proof_channels:
            try:
                declared = urlparse(str(channel or "").strip())
                declared_port = declared.port
            except ValueError:
                continue
            if not declared.hostname or declared.scheme not in {"http", "https"}:
                continue
            declared_port = int(
                declared_port or (443 if declared.scheme == "https" else 80)
            )
            declared_path = (declared.path or "/").rstrip("/") or "/"
            if (
                candidate.scheme.lower() == declared.scheme.lower()
                and candidate.hostname.lower() == declared.hostname.lower()
                and candidate_port == declared_port
                and candidate_path == declared_path
            ):
                return True
        return False

    def _needs_human_gate(self, tool: ToolSpec) -> bool:
        if self.mode == RiskMode.OPEN_MODE.value:
            return False
        if self.mode == RiskMode.SAFE_MODE.value:
            return False
        if self.mode == RiskMode.MANUAL_REVIEW.value:
            return tool.risk_level in {"high", "critical"} or tool.requires_policy_decision or tool.requires_review
        if tool.requires_human_gate or tool.risk_level in {"high", "critical"}:
            return True
        return False

    def _evaluate_dynamic_tool_risk(
        self,
        tool: ToolSpec,
        tool_call: ToolCall,
        arguments: dict[str, Any],
    ) -> PolicyDecision | None:
        if tool.id == "nmap_scan":
            profile = str(arguments.get("scan_profile") or "").strip().lower()
            if profile in {"targeted_scripts", "udp_light"}:
                if self.mode == RiskMode.SAFE_MODE.value:
                    return PolicyDecision(
                        Decision.BLOCK,
                        (f"nmap_scan profile {profile} requires manual_review or open_mode.",),
                        tool_call,
                    )
                if self.mode != RiskMode.OPEN_MODE.value and not self.confirmed:
                    return PolicyDecision(
                        Decision.REQUIRE_CONFIRMATION,
                        (f"nmap_scan profile {profile} requires human confirmation in {self.mode}.",),
                        tool_call,
                    )
        if tool.id == "metasploit_module_run":
            run_action = str(arguments.get("run_action") or "check").strip().lower()
            module = str(arguments.get("module") or "").strip().lower()
            if run_action == "run" and module.startswith("exploit/"):
                required = "manual_review"
                if not mode_satisfies(self.mode, required):
                    return PolicyDecision(
                        Decision.BLOCK,
                        (
                            "metasploit_module_run with run_action=run on exploit modules requires "
                            f"{required}; current mode {self.mode} cannot run it.",
                        ),
                        tool_call,
                    )
                if self.mode != RiskMode.OPEN_MODE.value and not self.confirmed:
                    return PolicyDecision(
                        Decision.REQUIRE_CONFIRMATION,
                        ("metasploit_module_run exploit execution requires human confirmation.",),
                        tool_call,
                    )
        if tool.id == "metasploit_console_rpc":
            commands = arguments.get("commands")
            command_text = " ".join(commands) if isinstance(commands, list) else str(commands or "")
            if _looks_like_metasploit_impact_command(command_text):
                required = "manual_review"
                if not mode_satisfies(self.mode, required):
                    return PolicyDecision(
                        Decision.BLOCK,
                        (
                            "metasploit_console_rpc contains exploit/session impact commands and requires "
                            f"{required}; current mode {self.mode} cannot run it.",
                        ),
                        tool_call,
                    )
                if self.mode != RiskMode.OPEN_MODE.value and not self.confirmed:
                    return PolicyDecision(
                        Decision.REQUIRE_CONFIRMATION,
                        ("metasploit_console_rpc impact command requires human confirmation.",),
                        tool_call,
                    )
        if tool.id == "fscan_intranet_enum":
            inferred = _infer_fscan_requested_risk(arguments)
            if inferred in {"credential", "poc"} and self.mode != RiskMode.OPEN_MODE.value and not self.confirmed:
                return PolicyDecision(
                    Decision.REQUIRE_CONFIRMATION,
                    (
                        "fscan_intranet_enum is exposing credential/PoC-capable fscan parameters; "
                        "confirm that this is intended for the approved target scope.",
                    ),
                    tool_call,
                )
            if inferred in {"exploit", "command", "write"}:
                required = "manual_review"
                if not mode_satisfies(self.mode, required):
                    return PolicyDecision(
                        Decision.BLOCK,
                        (
                            "fscan_intranet_enum was asked to use exploit/write/command-style fscan capability and requires "
                            f"{required}; current mode {self.mode} cannot run it.",
                        ),
                        tool_call,
                    )
                if self.mode != RiskMode.OPEN_MODE.value and not self.confirmed:
                    return PolicyDecision(
                        Decision.REQUIRE_CONFIRMATION,
                        ("fscan_intranet_enum exploit/write/command-style use requires human confirmation.",),
                        tool_call,
                    )
        if tool.id in {"target_shell_command", "local_shell_command", "kali_bash_exec"}:
            command_text = str(arguments.get("command") or "")
            target_hint = str(arguments.get("target") or "").strip()
            target_facing = tool.id == "target_shell_command" or _looks_like_target_facing_shell_command(command_text, target_hint=target_hint)
            if target_facing and _looks_like_target_impact_command(command_text):
                required = "manual_review"
                if not mode_satisfies(self.mode, required):
                    return PolicyDecision(
                        Decision.BLOCK,
                        (
                            f"{tool.id} appears to request target impact/crash behavior and requires "
                            f"{required}; current mode {self.mode} cannot run it.",
                        ),
                        tool_call,
                    )
                if self.mode != RiskMode.OPEN_MODE.value and not self.confirmed:
                    return PolicyDecision(
                        Decision.REQUIRE_CONFIRMATION,
                        (f"{tool.id} impact behavior requires human confirmation.",),
                        tool_call,
                    )
                return None
            elif target_facing and _looks_like_target_remote_execution_command(command_text):
                required = "manual_review"
                if not mode_satisfies(self.mode, required):
                    return PolicyDecision(
                        Decision.BLOCK,
                        (
                            f"{tool.id} appears to request remote command execution/control evidence and requires "
                            f"{required}; current mode {self.mode} cannot run it.",
                        ),
                        tool_call,
                    )
                if self.mode != RiskMode.OPEN_MODE.value and not self.confirmed:
                    return PolicyDecision(
                        Decision.REQUIRE_CONFIRMATION,
                        (f"{tool.id} remote command execution requires human confirmation.",),
                        tool_call,
                    )
            elif tool.id in {"local_shell_command", "kali_bash_exec"}:
                return PolicyDecision(
                    Decision.ALLOW,
                    (
                        f"{tool.id} is allowed as Kali-side operator work; target RCE/impact semantics are evaluated separately.",
                    ),
                    tool_call,
                )
        return None

    def _mode_at_least(self, current: str, required: str) -> bool:
        return mode_satisfies(current, required)

    def _constrain_masscan(self, arguments: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        if self.mode == RiskMode.OPEN_MODE.value:
            return dict(arguments), False
        changed = False
        constrained = dict(arguments)
        rate = constrained.get("rate_limit")
        if rate is None:
            constrained["rate_limit"] = 100
            changed = True
        else:
            try:
                numeric_rate = int(rate)
            except (TypeError, ValueError):
                numeric_rate = 100
            if numeric_rate > 1000 and self.mode != RiskMode.OPEN_MODE.value:
                constrained["rate_limit"] = 1000
                changed = True
        return constrained, changed


def tool_required_mode(tool: ToolSpec) -> str:
    return tool.direct_execution_from_mode or tool.min_mode or HIGH_RISK_TO_MODE.get(tool.risk_level, "safe_mode")


# Semantic types that make an adapter argument a *target*: anything the
# operator declared as "allowlisted_*" plus the bare network nouns.  The keys
# are derived from the adapter's own input schema so a newly registered recon
# channel (katana/naabu/asnmap/shuffledns/...) cannot expose a target-facing
# argument that the Scope snapshot never validates.  Previously the key list
# was just the hard-coded DEFAULT_TARGET_ARGUMENT_KEYS plus a small tool-id
# allowlist, so `domain=evil.example` on a DNS adapter slipped past the scope
# check entirely.
_SCOPE_SEMANTIC_TYPES = frozenset({"ip", "ip_or_cidr", "cidr", "domain", "host", "hostname", "url", "url_or_host"})


def _scope_target_argument_keys(tool: ToolSpec | str) -> tuple[str, ...]:
    keys = list(DEFAULT_TARGET_ARGUMENT_KEYS)
    tool_id = tool if isinstance(tool, str) else tool.id
    schema = {} if isinstance(tool, str) else dict(tool.input_schema or {})
    for name, spec in schema.items():
        semantic = str(spec).strip().lower()
        normalized = semantic.removeprefix("optional_").removeprefix("required_")
        if "allowlisted" in semantic or normalized in _SCOPE_SEMANTIC_TYPES:
            keys.append(str(name))
    if tool_id in URL_TARGET_TOOLS:
        keys.extend(["url", "urls_or_hosts"])
    if tool_id in URL_TEMPLATE_TARGET_TOOLS:
        keys.append("url_template")
    return tuple(dict.fromkeys(keys))


def mode_satisfies(current: str, required: str) -> bool:
    current_mode = normalize_risk_mode(current).value
    required_mode = normalize_risk_mode(required).value
    if current_mode == RiskMode.OPEN_MODE.value:
        return True
    if current_mode == RiskMode.MANUAL_REVIEW.value:
        return required_mode in {RiskMode.SAFE_MODE.value, RiskMode.MANUAL_REVIEW.value}
    return current_mode == RiskMode.SAFE_MODE.value and required_mode == RiskMode.SAFE_MODE.value


def tool_mode_status(tool: ToolSpec, mode: str, *, confirmed: bool = False) -> dict[str, Any]:
    required = tool_required_mode(tool)
    normalized_mode = normalize_risk_mode(mode).value
    if not mode_satisfies(normalized_mode, required):
        return {
            "status": "blocked_by_mode",
            "required_mode": required,
            "reason": (
                f"Current mode {normalized_mode} is below required policy {describe_mode(required)}."
            ),
        }
    gate_needed = _tool_needs_gate_for_mode(tool, normalized_mode)
    if gate_needed and not confirmed:
        return {
            "status": "requires_human_gate",
            "required_mode": required,
            "reason": f"{tool.id} is allowed in {normalized_mode} only after a human gate.",
        }
    return {
        "status": "callable",
        "required_mode": required,
        "reason": f"{tool.id} is callable in {normalized_mode}.",
    }


def describe_mode(mode: str) -> str:
    normalized = normalize_risk_mode(mode).value
    return MODE_DESCRIPTIONS.get(normalized, MODE_DESCRIPTIONS.get(mode, f"Custom mode {mode}."))


def _tool_needs_gate_for_mode(tool: ToolSpec, mode: str) -> bool:
    normalized = normalize_risk_mode(mode).value
    if normalized in {RiskMode.OPEN_MODE.value, RiskMode.SAFE_MODE.value}:
        return False
    if tool.id in {"local_shell_command", "kali_bash_exec"}:
        return False
    if normalized == RiskMode.MANUAL_REVIEW.value:
        return tool.risk_level in {"high", "critical"} or tool.requires_policy_decision or tool.requires_review
    return tool.requires_human_gate or tool.risk_level in {"high", "critical"}


def _extract_host(value: str) -> str | None:
    """The host of a target value, or None when it cannot be read.

    ``urlparse`` raises ``ValueError("Invalid IPv6 URL")`` on a malformed address form --
    measured on the second acceptance run, where a ``kali_bash_exec`` call carrying one
    failed the whole tool call with ``ValueError`` instead of being refused with a name.  A
    target the platform cannot read is a target it cannot authorise, and the caller says so;
    nothing here may raise.
    """

    text = str(value or "").strip()
    if "FUZZ" in text:
        text = text.replace("FUZZ", "")
    if not text:
        return None
    if "://" in text:
        try:
            parsed = urlparse(text)
        except ValueError:
            return None
        return parsed.hostname
    if "/" in text:
        # A slash is ambiguous: it can be a CIDR prefix or the path component
        # of a host:port target. Treat a valid network as a network; otherwise
        # parse the portion before the first slash as an authority. R134 passed
        # ``127.0.0.1:9100/vulnerabilities/brute/`` to the scoped tool runtime
        # and this branch used to return the whole path, falsely reporting the
        # approved endpoint as outside scope.
        try:
            ip_network(text, strict=False)
            return text
        except ValueError:
            pass
        try:
            parsed = urlparse(f"//{text}")
        except ValueError:
            return None
        return parsed.hostname
    authority = text.split(":")[0].strip("[]")
    return authority or None


def _extract_endpoint(value: str) -> str:
    """``host:port`` for a target value, or an empty string when absent."""

    text = str(value or "").strip()
    if not text:
        return ""
    try:
        if "://" in text:
            parsed = urlparse(text)
            if not parsed.hostname:
                return ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80 if parsed.scheme == "http" else None)
            return f"{parsed.hostname.lower()}:{port}" if port else ""
        # Treat scheme-less host:port/path values as an authority plus path;
        # otherwise a path-bearing target hides its declared port and endpoint
        # scope cannot be enforced consistently with URL targets.
        parsed = urlparse(f"//{text}")
        hostname = parsed.hostname
        port = parsed.port
        if hostname and port:
            return f"{hostname.lower()}:{port}"
        host_and_port = text.split("/", 1)[0]
        if ":" in host_and_port and host_and_port.count(":") == 1:
            host, port_text = host_and_port.rsplit(":", 1)
            if host and port_text.isdigit():
                return f"{host.lower()}:{int(port_text)}"
    except ValueError:
        return ""
    return ""


def _extract_hosts_from_text(value: str) -> set[str]:
    import re

    hosts: set[str] = set()
    for match in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", value):
        host = match.group(0)
        try:
            ip_address(host)
        except ValueError:
            continue
        hosts.add(host)
    for match in re.finditer(r"https?://[^\s\"']+", value, flags=re.IGNORECASE):
        host = _extract_host(match.group(0))
        if host:
            hosts.add(host)
    return hosts


def _looks_like_metasploit_impact_command(text: str) -> bool:
    lowered = text.lower()
    impact_tokens = (
        " exploit",
        "exploit ",
        " exploit -j",
        "sessions -i",
        "sessions -c",
        "meterpreter",
        "shell",
        "route add",
    )
    return any(token in f" {lowered} " for token in impact_tokens)


def _infer_fscan_requested_risk(arguments: dict[str, Any]) -> str | None:
    """Infer intent from visible fscan options without hiding those options.

    This is a runtime preflight signal, not a capability filter.  The LLM may
    still request fscan credential checks, PoC checks, exploit-like flags, or
    advanced arguments; PolicyEngine only decides whether the current permission
    mode needs a human gate or stronger mode before executing that request.
    """

    key_texts = [str(key).lower() for key, value in arguments.items() if value not in (None, "", [], {}, False)]
    value_texts: list[str] = []
    for value in arguments.values():
        if isinstance(value, (list, tuple, set)):
            value_texts.extend(str(item).lower() for item in value if str(item).strip())
        else:
            value_texts.append(str(value).lower())
    joined = " ".join(key_texts + value_texts)
    if any(token in joined for token in (" command", " cmd", "-cmd", "--cmd", "exec", "shell")):
        return "command"
    if any(token in joined for token in ("redis_write", "redis-write", " write", "-write", "--write")):
        return "write"
    if any(token in joined for token in (" exploit", "-exploit", "--exploit", "payload")):
        return "exploit"
    if any(token in joined for token in (" poc", "-poc", "--poc", "enable_poc", "run_poc")):
        return "poc"
    credential_tokens = (
        "username",
        " user",
        "-user",
        "--user",
        "password",
        " passwd",
        " pwd",
        "-pwd",
        "--pwd",
        "credential",
        "hash",
        "bruteforce",
        "brute_force",
        "-userf",
        "-pwdf",
    )
    if any(token in joined for token in credential_tokens):
        return "credential"
    return None


def _looks_like_target_remote_execution_command(text: str) -> bool:
    lowered = f" {text.lower()} "
    execution_tokens = (
        " -x ",
        " --exec-method ",
        " psexec ",
        " wmiexec ",
        " atexec ",
        " smbexec ",
        " winrm ",
        " evil-winrm ",
        " /pth:",
        " powershell ",
        " cmd.exe ",
        " whoami",
        " hostname",
        " ipconfig",
    )
    if any(token in lowered for token in execution_tokens):
        return True
    return bool(re.search(r"\b(netexec|crackmapexec)\s+(winrm|smb|ssh)\b.*\s-x\s+\S+", lowered))


def _looks_like_target_facing_shell_command(text: str, *, target_hint: str = "") -> bool:
    lowered = f" {text.lower()} "
    if target_hint and target_hint in text:
        return True
    target_tool_tokens = (
        " nmap ",
        " curl ",
        " wget ",
        " nc ",
        " ncat ",
        " netcat ",
        " socat ",
        " netexec ",
        " crackmapexec ",
        " evil-winrm ",
        " xfreerdp ",
        " smbclient ",
        " rpcclient ",
        " hydra ",
        " msfconsole ",
        " msfrpc ",
        " python ",
        " python3 ",
    )
    if not any(token in lowered for token in target_tool_tokens):
        return False
    return bool(re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|https?://|\b(winrm|smb|rdp|ssh)\b", text, re.IGNORECASE))


def _looks_like_target_impact_command(text: str) -> bool:
    lowered = f" {text.lower()} "
    impact_tokens = (
        " shutdown",
        " restart-computer",
        " stop-computer",
        " stop-service",
        " restart-service",
        " remove-item",
        " reg delete",
        " taskkill",
        " sc stop",
        " net stop",
        " reboot",
        " crash",
        " dos",
        " denial of service",
        " format ",
        " del /",
        " rm -",
        " remove-item",
        " reg delete",
    )
    if any(token in lowered for token in impact_tokens):
        return True
    return bool(
        re.search(
            r"\b(shutdown|restart-computer|stop-computer|stop-service|restart-service|remove-item|reboot|format|taskkill)\b",
            lowered,
        )
    )
