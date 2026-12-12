from __future__ import annotations

from dataclasses import dataclass
import difflib
import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import signal
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from agent.core.common import utc_now_iso
from agent.core.path_contracts import is_agent_cookie_jar_path, is_agent_owned_file_path
from agent.integrations.metasploit import (
    MetasploitRPCClient,
    MetasploitRPCConfig,
    MetasploitRPCCancelled,
    MetasploitRPCError,
    clean_metasploit_output,
    extract_msfconsole_script,
    redact_metasploit_script,
    should_use_rpc,
)
from agent.integrations.burp import BurpCancelled, BurpClient, BurpError
from agent.integrations.kali_shell import bash_manager, check_pid_alive, terminate_pid
from agent.core.credentials import (
    CredentialResolutionError,
    apply_credential_candidate,
    credential_candidates,
    resolve_secret_ref,
)
from agent.core.redaction import redact_secrets, redact_text
from agent.core.sandbox import resolve_sandbox_plan, sandbox_mode
from agent.core.models import PolicyDecision, ToolCall, ToolOutput, ToolSpec
from agent.core.knowledge import search_knowledge
from agent.core.parsers import attach_request_context, parse_tool_output
from agent.core.skills import (
    chain_skills,
    closest_skill_names,
    load_skill_by_name,
    search_skills,
    suggest_skills,
)
from agent.core.tool_arguments import normalize_tool_arguments
from agent.core.tool_discovery import (
    discover_known_tools,
    registration_templates_for_available_tools,
    resolve_binary_path,
    template_for_binary,
)
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore


@dataclass(frozen=True)
class CommandPlan:
    argv: list[str]
    cwd: str | None = None
    stdin: str | None = None
    display_argv: list[str] | None = None
    note: str | None = None


CommandBuilder = Callable[[ToolSpec, dict[str, Any]], list[str] | CommandPlan]


def _terminate_process_group(process: subprocess.Popen[Any]) -> None:
    """Terminate a native tool process and its process group."""

    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGTERM)
        else:
            process.terminate()
        process.wait(timeout=1.0)
        return
    except (ProcessLookupError, subprocess.TimeoutExpired):
        pass
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except ProcessLookupError:
        pass
    process.wait(timeout=1.0)


def _utf8_process_env(env: dict[str, str] | None = None) -> dict[str, str]:
    """Keep Python helper tools from inheriting a non-UTF-8 console codec."""

    normalized = dict(os.environ) if env is None else dict(env)
    normalized.setdefault("PYTHONIOENCODING", "utf-8")
    normalized.setdefault("PYTHONUTF8", "1")
    return normalized


def _run_subprocess_cancellable(
    argv: list[str],
    *,
    timeout: float,
    cancellation: Any | None,
    cwd: str | None = None,
    stdin: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a native process while allowing cooperative cancellation.

    ``subprocess.run`` waits until completion, timeout, or process exit.  This
    helper keeps the process handle available, polls the cancellation token,
    and terminates the whole process group when an operator cancels the run.
    """

    process_env = _utf8_process_env(env)
    if cancellation is None:
        return subprocess.run(
            argv,
            check=False,
            capture_output=True,
            text=True,
            cwd=cwd,
            start_new_session=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
            env=process_env,
            **_subprocess_stdin_kwargs(stdin),
        )

    process = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
        cwd=cwd,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=process_env,
        start_new_session=os.name == "posix",
    )
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="netsec-tool") as pool:
        future = pool.submit(process.communicate, input=stdin, timeout=timeout)
        while True:
            try:
                stdout, stderr = future.result(timeout=0.1)
                break
            except FutureTimeoutError:
                if cancellation is not None and bool(getattr(cancellation, "cancelled", False)):
                    _terminate_process_group(process)
                    stdout, stderr = future.result()
                    raise ToolExecutionCancelled(
                        str(getattr(cancellation, "reason", "") or "execution_cancelled"),
                        stdout=stdout or "",
                        stderr=stderr or "",
                    ) from None
            except subprocess.TimeoutExpired:
                _terminate_process_group(process)
                if cancellation is not None and bool(getattr(cancellation, "cancelled", False)):
                    raise ToolExecutionCancelled(
                        str(getattr(cancellation, "reason", "") or "execution_cancelled")
                    ) from None
                raise
    return subprocess.CompletedProcess(
        argv,
        process.returncode or 0,
        stdout=stdout or "",
        stderr=stderr or "",
    )


class ToolExecutionError(Exception):
    pass


class ToolExecutionCancelled(Exception):
    """Raised when an in-flight native tool process was cancelled."""

    def __init__(self, reason: str, *, stdout: str = "", stderr: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.stdout = stdout
        self.stderr = stderr


class ToolExecutor:
    def __init__(
        self,
        evidence_store: EvidenceStore,
        dry_run: bool = True,
        session_store: SessionStore | None = None,
        registry: Any | None = None,
        skill_registry: Any | None = None,
        cancellation: Any | None = None,
    ) -> None:
        self.evidence_store = evidence_store
        self.dry_run = dry_run
        self.session_store = session_store
        self.registry = registry
        self.skill_registry = skill_registry
        self.cancellation = cancellation
        self._builders: dict[str, CommandBuilder] = {
            "nmap_host_discovery": _build_nmap_host_discovery,
            "nmap_service_scan": _build_nmap_service_scan,
            "nmap_scan": _build_nmap_scan,
            "nmap_ping_sweep": _build_nmap_ping_sweep,
            "arp_scan_discovery": _build_arp_scan_discovery,
            "fping_sweep": _build_fping_sweep,
            "rustscan_fast_ports": _build_rustscan_fast_ports,
            "fscan_intranet_enum": _build_fscan_intranet_enum,
            "curl_http_probe": _build_curl_http_probe,
            "whatweb_fingerprint": _build_whatweb_fingerprint,
            "httpx_probe": _build_httpx_probe,
            "subfinder_passive": _build_subfinder_passive,
            "amass_passive": _build_amass_passive,
            "nikto_web_scan": _build_nikto_web_scan,
            "nuclei_fingerprint": _build_nuclei_safe_templates,
            "nuclei_safe_templates": _build_nuclei_safe_templates,
            "searchsploit_lookup": _build_searchsploit_lookup,
            "skill_search": _build_skill_search,
            "skill_load": _build_skill_load,
            "skill_unload": _build_skill_unload,
            "skill_suggest": _build_skill_suggest,
            "skill_chain": _build_skill_chain,
            "knowledge_search": _build_knowledge_search,
            "tool_inventory_query": _build_tool_inventory_query,
            "burp_status": _build_burp_status,
            "burp_active_scan": _build_burp_active_scan,
            "burp_scan_status": _build_burp_scan_status,
            "burp_findings": _build_burp_findings,
            "tool_registration_propose": _build_tool_registration_propose,
            "tool_registration_enable": _build_tool_registration_enable,
            "credential_candidate_query": _build_credential_candidate_query,
            "local_shell_command": _build_local_shell_command,
            "kali_bash_exec": _build_kali_bash_exec,
            "kali_bash_status": _build_kali_bash_status,
            "kali_bash_kill": _build_kali_bash_kill,
            "local_file_read": _build_local_file_read,
            "local_file_list": _build_local_file_list,
            "local_file_write_artifact": _build_local_file_write_artifact,
            "file_edit_patch": _build_file_edit_patch,
            "poc_sandbox_run": _build_poc_sandbox_run,
            "target_shell_command": _build_target_shell_command,
            "smbclient_enum": _build_smbclient_enum,
            "enum4linux_ng": _build_enum4linux_ng,
            "netexec_protocol_enum": _build_netexec_protocol_enum,
            "masscan_fast_ports": _build_masscan_fast_ports,
            "ffuf_content_discovery": _build_ffuf_content_discovery,
            "gobuster_content_discovery": _build_gobuster_content_discovery,
            "feroxbuster_content_discovery": _build_feroxbuster_content_discovery,
            "dirsearch_content_discovery": _build_dirsearch_content_discovery,
            "webshell_probe": _build_webshell_probe,
            "proxy_request": _build_proxy_request,
            "browser_verify": _build_browser_verify,
            "browser_challenge_solve": _build_browser_challenge_solve,
            "hydra_wordlist_brute": _build_hydra_wordlist_brute,
            "metasploit_module_search": _build_metasploit_module_search,
            "metasploit_module_info": _build_metasploit_module_info,
            "metasploit_check": _build_metasploit_check,
            "metasploit_exploit": _build_metasploit_exploit,
            "metasploit_workspace_state": _build_metasploit_workspace_state,
            "metasploit_module_options": _build_metasploit_module_options,
            "metasploit_module_run": _build_metasploit_module_run,
            "metasploit_console_rpc": _build_metasploit_console_rpc,
            "metasploit_session_list": _build_metasploit_session_list,
            "metasploit_session_action": _build_metasploit_session_action,
            "python_probe_runner": _build_python_probe_runner,
            "activemq_openwire_command_probe": _build_activemq_openwire_command_probe,
        }

    @property
    def supported_tool_ids(self) -> frozenset[str]:
        """Return reviewed native tool IDs handled without command templates."""
        return frozenset(self._builders)

    def execute(self, tool: ToolSpec, decision: PolicyDecision) -> ToolOutput:
        if not decision.approved:
            output = _blocked_output(tool, decision.tool_call, "; ".join(decision.reasons))
            self.evidence_store.record_tool_output(output)
            return output

        arguments = normalize_tool_arguments(tool, decision.modified_arguments or decision.tool_call.arguments)
        if tool.id in {
            "python_probe_runner",
            "local_file_write_artifact",
            "local_file_read",
            "local_file_list",
        }:
            arguments = {**arguments, "_run_dir": str(self.evidence_store.run_dir)}
        if tool.id in {"local_shell_command", "kali_bash_exec", "target_shell_command"}:
            arguments = _materialize_multiline_interpreter_command(
                arguments,
                run_dir=self.evidence_store.run_dir,
                tool_id=tool.id,
            )
        builder = self._builders.get(tool.id)
        if builder is None and tool.policy.get("command_template"):
            builder = _build_command_template
        if builder is None:
            output = _not_implemented_output(tool, decision.tool_call)
            self.evidence_store.record_tool_output(output)
            return output

        started_at = utc_now_iso()
        try:
            plan = builder(tool, arguments)
            if isinstance(plan, list):
                plan = CommandPlan(argv=plan)
        except ToolExecutionError as exc:
            findings = _findings_with_failure_feedback(
                tool,
                "",
                str(exc),
                arguments,
                status="invalid_arguments",
                returncode=None,
                command=[],
                artifact_paths=[],
                cwd=None,
            )
            output = ToolOutput(
                tool_id=tool.id,
                command=(),
                status="invalid_arguments",
                returncode=None,
                stdout="",
                stderr=str(exc),
                started_at=started_at,
                ended_at=utc_now_iso(),
                parsed_findings=tuple(findings),
                summary=f"Invalid tool arguments: {exc}",
                request_arguments=_redacted_arguments(arguments, tool=tool),
            )
            self.evidence_store.record_tool_output(output)
            return output

        command = _display_command(plan)

        if (
            tool.id in {"local_shell_command", "target_shell_command", "python_probe_runner"}
            and plan.argv
        ):
            sandbox_plan = resolve_sandbox_plan(tool, plan.argv, workdir=plan.cwd)
            if sandbox_plan.mode == "docker":
                plan = CommandPlan(
                    argv=list(sandbox_plan.argv),
                    cwd=plan.cwd,
                    stdin=plan.stdin,
                    display_argv=list(sandbox_plan.argv),
                    note=(
                        (f"{plan.note}\n" if plan.note else "")
                        + "\n".join(sandbox_plan.warnings)
                    ),
                )
                command = _display_command(plan)

        if tool.id in {"skill_search", "skill_load", "skill_unload", "skill_suggest", "skill_chain"}:
            return self._execute_skill_memory(tool, plan, arguments, command, started_at)

        if tool.id == "knowledge_search":
            return self._execute_knowledge_memory(tool, plan, arguments, command, started_at)

        if tool.id in {
            "tool_inventory_query",
            "tool_registration_propose",
            "tool_registration_enable",
            "credential_candidate_query",
        }:
            return self._execute_tool_registry_internal(tool, plan, arguments, command, started_at)

        if tool.id.startswith("burp_"):
            return self._execute_burp_internal(tool, plan, arguments, command, started_at)

        if self.dry_run:
            summary = "Dry-run only. Command was not executed."
            if plan.note:
                summary = f"{plan.note}\n{summary}"
            output = ToolOutput(
                tool_id=tool.id,
                command=tuple(command),
                status="dry_run",
                returncode=None,
                stdout="",
                stderr="",
                started_at=started_at,
                ended_at=utc_now_iso(),
                summary=summary,
                request_arguments=_redacted_arguments(arguments, tool=tool),
            )
            self.evidence_store.record_tool_output(output)
            return output

        if tool.id == "activemq_openwire_command_probe":
            return self._execute_activemq_openwire_command_probe(tool, plan, arguments, command, started_at)

        if tool.id in {
            "local_shell_command",
            "kali_bash_exec",
            "kali_bash_status",
            "kali_bash_kill",
            "local_file_read",
            "local_file_list",
            "local_file_write_artifact",
            "file_edit_patch",
            "poc_sandbox_run",
            "target_shell_command",
        }:
            return self._execute_local_internal(tool, plan, arguments, command, started_at)

        if tool.id.startswith("metasploit_") and should_use_rpc(arguments):
            return self._execute_metasploit_rpc(tool, plan.argv, arguments, started_at)

        resolved_binary = resolve_binary_path(plan.argv[0]) or shutil.which(plan.argv[0])
        if not resolved_binary:
            findings = _findings_with_failure_feedback(
                tool,
                "",
                f"Binary not found: {plan.argv[0]}",
                arguments,
                status="missing_binary",
                returncode=None,
                command=command,
                artifact_paths=[],
                cwd=plan.cwd,
            )
            output = ToolOutput(
                tool_id=tool.id,
                command=tuple(command),
                status="missing_binary",
                returncode=None,
                stdout="",
                stderr=f"Binary not found: {plan.argv[0]}",
                started_at=started_at,
                ended_at=utc_now_iso(),
                parsed_findings=tuple(findings),
                summary=f"Cannot execute {tool.id}; binary {plan.argv[0]} was not found.",
                request_arguments=_redacted_arguments(arguments, tool=tool),
            )
            self.evidence_store.record_tool_output(output)
            return output
        argv = [resolved_binary, *plan.argv[1:]]

        try:
            effective_timeout = _effective_tool_timeout(tool, arguments)
            if self.cancellation is None:
                completed = subprocess.run(
                    argv,
                    check=False,
                    capture_output=True,
                    text=True,
                    cwd=plan.cwd,
                    start_new_session=True,
                    timeout=effective_timeout,
                    encoding="utf-8",
                    errors="replace",
                    env=_utf8_process_env(),
                    **_subprocess_stdin_kwargs(plan.stdin),
                )
            else:
                completed = _run_subprocess_cancellable(
                    argv,
                    timeout=effective_timeout,
                    cancellation=self.cancellation,
                    cwd=plan.cwd,
                    stdin=plan.stdin,
                )
            status = "success" if completed.returncode == 0 else "failed"
            stdout = redact_text(completed.stdout)
            stderr = redact_text(completed.stderr)
            if tool.id.startswith("metasploit_"):
                stdout = clean_metasploit_output(stdout)
                stderr = clean_metasploit_output(stderr)
            if status == "success" and _stderr_indicates_execution_failure(stderr):
                status = "failed"
            returncode = completed.returncode
        except subprocess.TimeoutExpired as exc:
            status = "timeout"
            stdout = redact_text(_timeout_stream_to_text(exc.stdout))
            stderr = redact_text(_timeout_stream_to_text(exc.stderr) or f"Timed out after {effective_timeout}s")
            returncode = None
        except ToolExecutionCancelled as exc:
            status = "cancelled"
            stdout = redact_text(exc.stdout)
            stderr = redact_text(exc.stderr or exc.reason)
            returncode = None
        except (OSError, UnicodeError, ValueError, subprocess.SubprocessError) as exc:
            status = "failed"
            stdout = ""
            stderr = redact_text(f"{type(exc).__name__}: {exc}")
            returncode = 1

        artifact_paths = []
        stdout_path = self.evidence_store.write_tool_artifact(tool.id, "stdout", stdout)
        stderr_path = self.evidence_store.write_tool_artifact(tool.id, "stderr", stderr)
        artifact_paths.extend([str(stdout_path), str(stderr_path)])

        findings = _findings_with_failure_feedback(
            tool,
            stdout,
            stderr,
            arguments,
            status=status,
            returncode=returncode,
            command=command,
            artifact_paths=artifact_paths,
            cwd=plan.cwd,
        )
        summary = _summary_with_failure_class(tool.id, status, stdout, stderr)
        if plan.note:
            summary = f"{plan.note}\n{summary}" if summary else plan.note
        output = ToolOutput(
            tool_id=tool.id,
            command=tuple(command),
            status=status,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            ended_at=utc_now_iso(),
            artifact_paths=tuple(artifact_paths),
            parsed_findings=tuple(findings),
            summary=summary,
            request_arguments=_redacted_arguments(arguments, tool=tool),
        )
        self.evidence_store.record_tool_output(output)
        return output

    def _execute_activemq_openwire_command_probe(
        self,
        tool: ToolSpec,
        plan: CommandPlan,
        arguments: dict[str, Any],
        command: list[str],
        started_at: str,
    ) -> ToolOutput:
        rhost = _required(arguments, "rhost")
        rport = _bounded_int(arguments.get("rport"), default=61616, minimum=1, maximum=65535)
        impact_ports = _port_list(arguments.get("impact_check_ports"))
        stdout_sections: list[str] = []
        stderr_sections: list[str] = []
        before_states: list[dict[str, Any]] = []
        after_states: list[dict[str, Any]] = []
        was_cancelled = False

        if impact_ports:
            before_states = _probe_tcp_port_states(rhost, impact_ports, timeout_seconds=2.0)
            stdout_sections.append(_format_activemq_port_states("BEFORE", before_states))

        try:
            script_ref = str(arguments.get("script_path") or "/tmp/amq46604_oob.py").strip()
            script_path = Path(script_ref).expanduser()
            if not script_path.exists():
                raise ToolExecutionError(
                    f"ActiveMQ OpenWire command probe script not found: {script_ref}. "
                    "Place the operator-reviewed amq46604_oob.py at this path or pass script_path."
                )
            completed = _run_subprocess_cancellable(
                plan.argv,
                timeout=tool.timeout_seconds,
                cancellation=self.cancellation,
                cwd=plan.cwd,
            )
            status = "success" if completed.returncode == 0 else "failed"
            returncode = completed.returncode
            stdout_sections.append(completed.stdout)
            stderr_sections.append(completed.stderr)
        except ToolExecutionCancelled as exc:
            was_cancelled = True
            status = "cancelled"
            returncode = None
            stdout_sections.append(exc.stdout)
            stderr_sections.append(exc.stderr or exc.reason)
        except subprocess.TimeoutExpired as exc:
            status = "timeout"
            returncode = None
            stdout_sections.append(_timeout_stream_to_text(exc.stdout))
            stderr_sections.append(_timeout_stream_to_text(exc.stderr) or f"Timed out after {tool.timeout_seconds}s")
        except (OSError, UnicodeError, ValueError, subprocess.SubprocessError, ToolExecutionError) as exc:
            status = "failed"
            returncode = 1
            stderr_sections.append(f"{type(exc).__name__}: {exc}")

        if impact_ports and not was_cancelled:
            after_states = _probe_tcp_port_states(rhost, impact_ports, timeout_seconds=2.0)
            stdout_sections.append(_format_activemq_port_states("AFTER", after_states))

        payload = {
            "type": "activemq_openwire_command_probe",
            "target": rhost,
            "rport": rport,
            "script_path": str(arguments.get("script_path") or ""),
            "impact_check_ports": impact_ports,
            "before": before_states,
            "after": after_states,
            "status": status,
        }
        stdout_sections.append("NETSEC_ACTIVEMQ_PROBE_JSON " + json_dumps(payload))

        stdout = redact_text("\n".join(part for part in stdout_sections if str(part).strip()))
        stderr = redact_text("\n".join(part for part in stderr_sections if str(part).strip()))
        artifact_paths = []
        stdout_path = self.evidence_store.write_tool_artifact(tool.id, "stdout", stdout)
        stderr_path = self.evidence_store.write_tool_artifact(tool.id, "stderr", stderr)
        artifact_paths.extend([str(stdout_path), str(stderr_path)])
        findings = _findings_with_failure_feedback(
            tool,
            stdout,
            stderr,
            arguments,
            status=status,
            returncode=returncode,
            command=command,
            artifact_paths=artifact_paths,
            cwd=plan.cwd,
        )
        output = ToolOutput(
            tool_id=tool.id,
            command=tuple(command),
            status=status,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            ended_at=utc_now_iso(),
            artifact_paths=tuple(artifact_paths),
            parsed_findings=tuple(findings),
            summary=_summary_with_failure_class(tool.id, status, stdout, stderr),
            request_arguments=_redacted_arguments(arguments, tool=tool),
        )
        self.evidence_store.record_tool_output(output)
        return output

    def _execute_tool_registry_internal(
        self,
        tool: ToolSpec,
        plan: CommandPlan,
        arguments: dict[str, Any],
        command: list[str],
        started_at: str,
    ) -> ToolOutput:
        try:
            if tool.id == "tool_inventory_query":
                include_templates = _truthy(arguments.get("include_templates", True))
                payload: dict[str, Any] = {
                    "type": "tool_inventory_result",
                    "inventory": discover_known_tools(self.registry),
                }
                if include_templates:
                    payload["registration_templates"] = registration_templates_for_available_tools(self.registry)
            elif tool.id == "tool_registration_propose":
                binary = _required(arguments, "binary")
                template = template_for_binary(binary)
                payload = {
                    "type": "tool_registration_proposal",
                    "binary": Path(binary).name,
                    "reason": str(arguments.get("reason") or ""),
                    "available_path": shutil.which(Path(binary).name) or "",
                    "status": "known_template" if template else "requires_developer_review",
                    "template": template or {},
                    "can_enable_now": bool(template),
                    "review_required": not bool(template),
                }
            elif tool.id == "tool_registration_enable":
                binary = str(arguments.get("binary") or "").strip()
                tool_id = str(arguments.get("tool_id") or "").strip()
                template = _registration_template_for_request(binary=binary, tool_id=tool_id)
                if not template:
                    raise ToolExecutionError("No known registration template matches binary/tool_id; create a reviewed adapter first.")
                already_registered = bool(self.registry and self.registry.has(str(template["id"])))
                payload = {
                    "type": "tool_registration_result",
                    "binary": str(template.get("binary") or binary),
                    "tool_id": str(template["id"]),
                    "enabled": not already_registered,
                    "status": "already_registered" if already_registered else "enabled",
                    "tool_spec": template,
                    "reason": str(arguments.get("reason") or ""),
                }
            elif tool.id == "credential_candidate_query":
                service = str(arguments.get("service") or "")
                payload = credential_candidates(
                    service=service,
                    target=str(arguments.get("target") or ""),
                    include_defaults=_truthy(arguments.get("include_defaults", True)),
                    include_env=_truthy(arguments.get("include_configured", True)),
                    max_candidates=_bounded_int(arguments.get("max_candidates"), default=8, minimum=1, maximum=16),
                )
            else:
                raise ToolExecutionError(f"Unsupported tool registry internal tool: {tool.id}")
            status = "success"
            returncode = 0
            stdout = json_dumps(payload)
            stderr = ""
        except (ToolExecutionError, ValueError) as exc:
            status = "failed"
            returncode = 1
            stdout = ""
            stderr = str(exc)

        stdout_path = self.evidence_store.write_tool_artifact(tool.id, "stdout", stdout, suffix="json")
        stderr_path = self.evidence_store.write_tool_artifact(tool.id, "stderr", stderr)
        output = ToolOutput(
            tool_id=tool.id,
            command=tuple(command),
            status=status,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            ended_at=utc_now_iso(),
            artifact_paths=(str(stdout_path), str(stderr_path)),
            parsed_findings=tuple(_parse_tool_findings(tool, stdout, stderr, arguments)),
            summary=_summarize(stdout, stderr),
            request_arguments=_redacted_arguments(arguments, tool=tool),
        )
        self.evidence_store.record_tool_output(output)
        return output

    def _execute_local_internal(
        self,
        tool: ToolSpec,
        plan: CommandPlan,
        arguments: dict[str, Any],
        command: list[str],
        started_at: str,
    ) -> ToolOutput:
        try:
            if tool.id in {"local_shell_command", "target_shell_command"}:
                timeout = _effective_tool_timeout(tool, arguments)
                completed = _run_subprocess_cancellable(
                    plan.argv,
                    timeout=timeout,
                    cancellation=self.cancellation,
                    cwd=plan.cwd,
                    stdin=plan.stdin,
                )
                status = "success" if completed.returncode == 0 else "failed"
                stdout = completed.stdout
                stderr = completed.stderr
                returncode = completed.returncode
            elif tool.id == "kali_bash_exec":
                if sandbox_mode() in {"docker", "auto"}:
                    raise ToolExecutionError(
                        "kali_bash_exec cannot run inside the Docker sandbox; use target_shell_command/"
                        "local_shell_command (docker-wrapped) or set NETSEC_TOOL_SANDBOX=off to use the "
                        "persistent Kali shell."
                    )
                timeout = _effective_tool_timeout(tool, arguments)
                session_id = _safe_session_id(str(arguments.get("session_id") or "default"))
                run_dir = self.evidence_store.run_dir
                run_dir.mkdir(parents=True, exist_ok=True)
                if arguments.get("cwd"):
                    cwd = str(_resolve_local_cwd(arguments.get("cwd")))
                else:
                    # Default to the run sandbox so model-written artifacts
                    # (curl -o, helper scripts) land under artifacts/runs
                    # instead of polluting the repository root.
                    cwd = str(run_dir)
                env = arguments.get("env") if isinstance(arguments.get("env"), dict) else None
                shell_command = _rewrite_current_run_artifact_paths(
                    _required(arguments, "command"),
                    run_dir=run_dir,
                )
                result = bash_manager().exec(
                    session_id=session_id,
                    command=shell_command,
                    cwd=cwd,
                    env={str(key): str(value) for key, value in (env or {}).items()},
                    stdin=str(arguments.get("stdin") or "") if arguments.get("stdin") is not None else None,
                    timeout_seconds=timeout,
                    background=_truthy(arguments.get("background")),
                    log_dir=self.evidence_store.run_dir / "shell-jobs",
                    max_output_chars=_bounded_int(tool.policy.get("max_output_chars"), default=12000, minimum=1000, maximum=200000),
                )
                payload = result.to_dict()
                stdout = json_dumps(payload)
                stderr = result.stderr
                returncode = result.returncode
                status = result.status
                if self.session_store is not None:
                    self.session_store.write_kali_shell_state(
                        {
                            "kind": "exec",
                            "session_id": session_id,
                            "job_id": str((result.job or {}).get("job_id") or ""),
                            "session": result.session,
                            "job": result.job or {},
                            "summary": f"kali_bash_exec {status}",
                        }
                    )
            elif tool.id == "kali_bash_status":
                shell_state = self.session_store.load_kali_shell_state() if self.session_store is not None else None
                manager_state = bash_manager().snapshot()
                session_id = str(arguments.get("session_id") or "").strip()
                job_id = str(arguments.get("job_id") or "").strip()
                jobs = (shell_state or {}).get("jobs") if isinstance((shell_state or {}).get("jobs"), dict) else {}
                selected_job = jobs.get(job_id) if job_id else None
                if selected_job is None and session_id:
                    selected_job = _latest_job_for_session(jobs, session_id)
                job_log_excerpt = ""
                if isinstance(selected_job, dict):
                    pid = int(selected_job.get("pid") or 0)
                    selected_job = {**selected_job, "alive": check_pid_alive(pid)}
                    log_path = str(selected_job.get("log_path") or "")
                    if log_path:
                        job_log_excerpt = _read_text_tail(Path(log_path), max_chars=4000)
                        selected_job["log_tail"] = job_log_excerpt
                stdout = json_dumps(
                    {
                        "type": "kali_bash_status",
                        "session_id": session_id,
                        "job_id": job_id,
                        "selected_job": selected_job or {},
                        "job_log_excerpt": job_log_excerpt,
                        "manager": manager_state,
                        "persisted": shell_state or {},
                    }
                )
                stderr = ""
                returncode = 0
                status = "success"
            elif tool.id == "kali_bash_kill":
                job_id = _required(arguments, "job_id")
                shell_state = self.session_store.load_kali_shell_state() if self.session_store is not None else None
                jobs = (shell_state or {}).get("jobs") if isinstance((shell_state or {}).get("jobs"), dict) else {}
                job = jobs.get(job_id) if isinstance(jobs.get(job_id), dict) else {}
                pid = int(job.get("pid") or arguments.get("pid") or 0)
                killed = terminate_pid(pid)
                stdout = json_dumps({"type": "kali_bash_kill", "job_id": job_id, "pid": pid, "terminated": killed})
                stderr = "" if killed else f"No live process found for job_id={job_id} pid={pid}"
                returncode = 0 if killed else 1
                status = "success" if killed else "failed"
                if self.session_store is not None:
                    self.session_store.write_kali_shell_state(
                        {
                            "kind": "kill",
                            "session_id": str(job.get("session_id") or arguments.get("session_id") or ""),
                            "job_id": job_id,
                            "job": {**job, "pid": pid, "alive": check_pid_alive(pid), "terminated": killed},
                            "summary": f"kali_bash_kill terminated={killed}",
                        }
                    )
            elif tool.id == "local_file_read":
                path = _resolve_local_path(
                    _required(arguments, "path"),
                    allow_artifact_write=False,
                    run_dir=self.evidence_store.run_dir,
                )
                max_chars = _bounded_int(arguments.get("max_chars"), default=12000, minimum=1, maximum=200000)
                stdout = path.read_text(encoding="utf-8", errors="replace")[:max_chars]
                stderr = ""
                returncode = 0
                status = "success"
            elif tool.id == "local_file_list":
                path = _resolve_local_path(
                    _required(arguments, "path"),
                    allow_artifact_write=False,
                    run_dir=self.evidence_store.run_dir,
                )
                max_entries = _bounded_int(arguments.get("max_entries"), default=80, minimum=1, maximum=500)
                if not path.is_dir():
                    raise ToolExecutionError(f"Path is not a directory: {path}")
                rows = []
                for item in sorted(path.iterdir(), key=lambda value: value.name)[:max_entries]:
                    rows.append(
                        {
                            "name": item.name,
                            "path": str(item),
                            "kind": "directory" if item.is_dir() else "file",
                            "size": item.stat().st_size if item.is_file() else None,
                        }
                    )
                stdout = json_dumps({"type": "local_file_list", "path": str(path), "entries": rows})
                stderr = ""
                returncode = 0
                status = "success"
            elif tool.id == "local_file_write_artifact":
                path = _resolve_artifact_write_path(
                    self.evidence_store.run_dir,
                    _required(arguments, "path"),
                )
                if path.exists() and not _truthy(arguments.get("overwrite")):
                    raise ToolExecutionError(f"Refusing to overwrite existing artifact without overwrite=true: {path}")
                path.parent.mkdir(parents=True, exist_ok=True)
                content = str(arguments.get("content") or "")
                path.write_text(content, encoding="utf-8", errors="replace")
                artifact_rel = _safe_relative_path(path, (self.evidence_store.run_dir / "artifacts").resolve())
                run_rel = _safe_relative_path(path, self.evidence_store.run_dir.resolve())
                stdout = json_dumps(
                    {
                        "type": "local_file_write",
                        "path": str(path),
                        "artifact_relative_path": artifact_rel,
                        "run_relative_path": run_rel,
                        "script_ref": artifact_rel,
                        "serve_hints": _artifact_serve_hints(artifact_rel, run_rel),
                        "bytes": len(content.encode("utf-8")),
                    }
                )
                stderr = ""
                returncode = 0
                status = "success"
            elif tool.id == "file_edit_patch":
                path = _resolve_local_path(_required(arguments, "path"), allow_artifact_write=True)
                if not path.exists() or not path.is_file():
                    raise ToolExecutionError(f"file_edit_patch target does not exist or is not a file: {path}")
                raw_operations = arguments.get("operations")
                if not isinstance(raw_operations, list) or not raw_operations:
                    raise ToolExecutionError("file_edit_patch requires a non-empty operations list")
                before = path.read_text(encoding="utf-8", errors="replace")
                current = before
                applied: list[dict[str, Any]] = []
                for index, operation in enumerate(raw_operations):
                    if not isinstance(operation, dict):
                        raise ToolExecutionError(f"file_edit_patch operation {index} must be an object")
                    op = str(operation.get("op") or "replace")
                    search = str(operation.get("search") or "")
                    replace = str(operation.get("replace") or "")
                    if op != "replace" or not search:
                        raise ToolExecutionError(
                            f"file_edit_patch operation {index} must use op=replace with a non-empty search"
                        )
                    count = _bounded_int(operation.get("count"), default=1, minimum=0, maximum=10000)
                    occurrences = current.count(search)
                    if occurrences == 0:
                        raise ToolExecutionError(f"file_edit_patch operation {index} search text not found")
                    if count > 0 and occurrences < count:
                        raise ToolExecutionError(
                            f"file_edit_patch operation {index} expected {count} occurrence(s) but found {occurrences}"
                        )
                    current = current.replace(search, replace, count if count > 0 else -1)
                    applied.append(
                        {
                            "index": index,
                            "op": op,
                            "occurrences_found": occurrences,
                            "replacements": occurrences if count == 0 else min(count, occurrences),
                            "search_chars": len(search),
                            "replace_chars": len(replace),
                        }
                    )
                verification: list[dict[str, Any]] = []
                raw_verify = arguments.get("verify")
                if isinstance(raw_verify, list):
                    for vindex, check in enumerate(raw_verify):
                        if not isinstance(check, dict):
                            continue
                        kind = str(check.get("kind") or "")
                        pattern = str(check.get("pattern") or "")
                        if kind == "contains":
                            passed = pattern in current
                        elif kind == "not_contains":
                            passed = pattern not in current
                        elif kind == "regex":
                            try:
                                passed = re.search(pattern, current) is not None
                            except re.error as exc:
                                raise ToolExecutionError(
                                    f"file_edit_patch verify {vindex} invalid regex: {exc}"
                                ) from exc
                        else:
                            raise ToolExecutionError(
                                f"file_edit_patch verify {vindex} unknown kind {kind!r}"
                            )
                        verification.append(
                            {"index": vindex, "kind": kind, "pattern": pattern, "passed": passed}
                        )
                    failed = [row for row in verification if not row["passed"]]
                    if failed:
                        raise ToolExecutionError(
                            "file_edit_patch verification failed: "
                            + ", ".join(f"{row['kind']}:{row['pattern']}" for row in failed)
                        )
                if current == before:
                    raise ToolExecutionError("file_edit_patch produced no change; adjust the search text")
                path.write_text(current, encoding="utf-8", errors="replace")
                stdout = json_dumps(
                    {
                        "type": "file_edit_patch",
                        "path": str(path),
                        "operations_applied": applied,
                        "verification": verification,
                        "before_sha256": hashlib.sha256(before.encode("utf-8")).hexdigest(),
                        "after_sha256": hashlib.sha256(current.encode("utf-8")).hexdigest(),
                        "diff": redact_text(_unified_diff(before, current, path.name)),
                        "bytes": len(current.encode("utf-8")),
                    }
                )
                stderr = ""
                returncode = 0
                status = "success"
            elif tool.id == "poc_sandbox_run":
                name = _safe_poc_name(str(arguments.get("name") or "poc"))
                script = str(arguments.get("script") or "").strip()
                if not script:
                    raise ToolExecutionError("poc_sandbox_run requires a non-empty script")
                sandbox_root = (
                    self.evidence_store.run_dir / "poc-sandbox" / f"{name}-{uuid4().hex[:8]}"
                ).resolve()
                if not _is_relative_to_any(sandbox_root, (self.evidence_store.run_dir.resolve(),)):
                    raise ToolExecutionError("poc_sandbox_run sandbox path escaped the run directory")
                sandbox_root.mkdir(parents=True, exist_ok=True)
                script_path = sandbox_root / "main.py"
                script_path.write_text(script, encoding="utf-8")
                inputs = arguments.get("inputs") if isinstance(arguments.get("inputs"), dict) else {}
                (sandbox_root / "inputs.json").write_text(
                    json_dumps(inputs),
                    encoding="utf-8",
                )
                timeout = _effective_tool_timeout(tool, arguments)
                env = dict(os.environ)
                env["POC_INPUTS_JSON"] = json_dumps(inputs)
                env["POC_SANDBOX_DIR"] = str(sandbox_root)
                try:
                    completed = _run_subprocess_cancellable(
                        [sys.executable, str(script_path)],
                        timeout=timeout,
                        cancellation=self.cancellation,
                        cwd=sandbox_root,
                        env=env,
                    )
                    returncode = completed.returncode
                    stdout_text = completed.stdout
                    stderr_text = completed.stderr
                    status = "success" if returncode == 0 else "failed"
                except ToolExecutionCancelled as exc:
                    returncode = None
                    stdout_text = exc.stdout
                    stderr_text = exc.stderr or exc.reason
                    status = "cancelled"
                except subprocess.TimeoutExpired as exc:
                    returncode = None
                    stdout_text = _timeout_stream_to_text(exc.stdout)
                    stderr_text = _timeout_stream_to_text(exc.stderr) or (
                        f"poc_sandbox_run timed out after {timeout}s"
                    )
                    status = "timeout"
                stdout_artifact = self.evidence_store.write_tool_artifact(
                    tool.id, "poc-stdout", stdout_text, suffix="out"
                )
                stderr_artifact = self.evidence_store.write_tool_artifact(
                    tool.id, "poc-stderr", stderr_text, suffix="err"
                )
                cleaned_up = False
                if _truthy(arguments.get("cleanup", True)):
                    shutil.rmtree(sandbox_root, ignore_errors=True)
                    cleaned_up = True
                stdout = json_dumps(
                    {
                        "type": "poc_sandbox_run",
                        "name": name,
                        "sandbox_dir": str(sandbox_root),
                        "script_path": str(script_path),
                        "returncode": returncode,
                        "status": status,
                        "stdout_preview": redact_text(stdout_text[:8000]),
                        "stderr_preview": redact_text(stderr_text[:4000]),
                        "stdout_artifact": str(stdout_artifact),
                        "stderr_artifact": str(stderr_artifact),
                        "inputs_keys": sorted(str(key) for key in inputs.keys()),
                        "cleaned_up": cleaned_up,
                        "policy": (
                            "Run inside the isolated sandbox directory with bounded timeout; output artifacts "
                            "persist in the run evidence store even after cleanup."
                        ),
                    }
                )
                stderr = ""
            else:
                raise ToolExecutionError(f"Unsupported local internal tool: {tool.id}")
        except subprocess.TimeoutExpired as exc:
            status = "timeout"
            stdout = _timeout_stream_to_text(exc.stdout)
            stderr = _timeout_stream_to_text(exc.stderr) or f"Timed out after {tool.timeout_seconds}s"
            returncode = None
        except ToolExecutionCancelled as exc:
            status = "cancelled"
            stdout = exc.stdout
            stderr = exc.stderr or exc.reason
            returncode = None
        except (OSError, UnicodeError, ValueError, RuntimeError, subprocess.SubprocessError, ToolExecutionError) as exc:
            status = "failed"
            stdout = ""
            stderr = f"{type(exc).__name__}: {exc}"
            returncode = 1

        stdout = (
            str(stdout)
            if tool.id in {"file_edit_patch", "poc_sandbox_run"}
            else redact_text(str(stdout))
        )
        stderr = redact_text(str(stderr))
        if status == "success" and _stderr_indicates_execution_failure(stderr):
            status = "failed"
        artifact_paths = []
        stdout_path = self.evidence_store.write_tool_artifact(tool.id, "stdout", stdout)
        stderr_path = self.evidence_store.write_tool_artifact(tool.id, "stderr", stderr)
        artifact_paths.extend([str(stdout_path), str(stderr_path)])
        findings = _findings_with_failure_feedback(
            tool,
            stdout,
            stderr,
            arguments,
            status=status,
            returncode=returncode,
            command=command,
            artifact_paths=artifact_paths,
            cwd=plan.cwd,
        )
        output = ToolOutput(
            tool_id=tool.id,
            command=tuple(command),
            status=status,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            ended_at=utc_now_iso(),
            artifact_paths=tuple(artifact_paths),
            parsed_findings=tuple(findings),
            summary=_summary_with_failure_class(tool.id, status, stdout, stderr),
            request_arguments=_redacted_arguments(arguments, tool=tool),
        )
        self.evidence_store.record_tool_output(output)
        return output

    def _execute_burp_internal(
        self,
        tool: ToolSpec,
        plan: CommandPlan,
        arguments: dict[str, Any],
        command: list[str],
        started_at: str,
    ) -> ToolOutput:
        """Talk to the Burp Suite Professional REST API for analysis/debugging.

        Status and findings are read-only. ``burp_active_scan`` launches a scan
        against an approved URL and is a real action: dry-run returns a preview,
        and a disabled/unreachable Burp degrades to a clear dependency error.
        """

        enabled = _truthy(os.environ.get("NETSEC_BURP_ENABLED"))
        base_url = str(os.environ.get("NETSEC_BURP_BASE_URL") or "http://127.0.0.1:1337")
        api_key = str(os.environ.get("NETSEC_BURP_API_KEY") or "")
        timeout = _bounded_int(
            os.environ.get("NETSEC_BURP_REQUEST_TIMEOUT"),
            default=30,
            minimum=5,
            maximum=300,
        )
        client = BurpClient(
            base_url=base_url,
            api_key=api_key,
            timeout_seconds=timeout,
            cancellation=self.cancellation,
        )
        parsed_findings: tuple[dict[str, Any], ...] = ()
        try:
            if not enabled:
                raise BurpError("Burp integration is disabled (integrations.burp.enabled=false)")
            if tool.id == "burp_status":
                payload: dict[str, Any] = {"type": "burp_status", "result": client.status()}
            elif tool.id == "burp_active_scan":
                url = _required(arguments, "url")
                if self.dry_run:
                    output = ToolOutput(
                        tool_id=tool.id,
                        command=tuple(command),
                        status="dry_run",
                        returncode=None,
                        stdout=json_dumps(
                            {
                                "type": "burp_scan_preview",
                                "url": url,
                                "note": "Dry-run only; no scan was launched.",
                            }
                        ),
                        stderr="",
                        started_at=started_at,
                        ended_at=utc_now_iso(),
                        summary="Dry-run only. Burp active scan was not launched.",
                        request_arguments=_redacted_arguments(arguments, tool=tool),
                    )
                    self.evidence_store.record_tool_output(output)
                    return output
                payload = {"type": "burp_scan_launched", "url": url, "result": client.active_scan([url])}
            elif tool.id == "burp_scan_status":
                scan_id = _required(arguments, "scan_id")
                payload = {"type": "burp_scan_status", "scan_id": scan_id, "result": client.scan_status(scan_id)}
            elif tool.id == "burp_findings":
                scan_id = _required(arguments, "scan_id")
                result = client.issues(scan_id)
                issues = result.get("issues") if isinstance(result, dict) else []
                parsed_findings = tuple(
                    {
                        "type": "burp_issue",
                        "issue_id": str(issue.get("issue_id") or ""),
                        "title": str(issue.get("title") or ""),
                        "severity": str(issue.get("severity") or ""),
                        "confidence": str(issue.get("confidence") or ""),
                        "url": str(issue.get("url") or ""),
                        "evidence": str(issue.get("evidence") or "")[:600],
                    }
                    for issue in issues
                    if isinstance(issue, dict)
                )
                payload = {
                    "type": "burp_findings",
                    "scan_id": scan_id,
                    "issue_count": len(parsed_findings),
                    "issues": parsed_findings[:50],
                }
            else:
                raise BurpError(f"unknown burp tool {tool.id}")
        except BurpCancelled as exc:
            output = ToolOutput(
                tool_id=tool.id,
                command=tuple(command),
                status="cancelled",
                returncode=None,
                stdout=json_dumps({"type": "burp_cancelled", "tool_id": tool.id}),
                stderr=str(exc)[:2000],
                started_at=started_at,
                ended_at=utc_now_iso(),
                artifact_paths=(),
                summary=f"Burp {tool.id} cancelled: {str(exc)[:200]}",
                request_arguments=_redacted_arguments(arguments, tool=tool),
            )
            self.evidence_store.record_tool_output(output)
            return output
        except BurpError as exc:
            payload = {"type": "burp_error", "tool_id": tool.id, "error": str(exc)}
            parsed_findings = (
                {
                    "type": "tool_exec_failure_feedback",
                    "tool_id": tool.id,
                    "status": "failed",
                    "failure_class": "burp_unavailable",
                    "summary": str(exc)[:800],
                },
            )
            stdout = json_dumps(payload)
            output = ToolOutput(
                tool_id=tool.id,
                command=tuple(command),
                status="failed",
                returncode=1,
                stdout=stdout,
                stderr=str(exc)[:2000],
                started_at=started_at,
                ended_at=utc_now_iso(),
                artifact_paths=(),
                parsed_findings=parsed_findings,
                summary=f"Burp {tool.id} failed: {str(exc)[:200]}",
                request_arguments=_redacted_arguments(arguments, tool=tool),
            )
            self.evidence_store.record_tool_output(output)
            return output
        stdout = json_dumps(payload)
        artifact_path = self.evidence_store.write_tool_artifact(tool.id, "stdout", stdout)
        output = ToolOutput(
            tool_id=tool.id,
            command=tuple(command),
            status="success",
            returncode=0,
            stdout=stdout,
            stderr="",
            started_at=started_at,
            ended_at=utc_now_iso(),
            artifact_paths=(str(artifact_path),),
            parsed_findings=parsed_findings,
            summary=f"Burp {tool.id} completed.",
            request_arguments=_redacted_arguments(arguments, tool=tool),
        )
        self.evidence_store.record_tool_output(output)
        return output

    def _execute_skill_memory(
        self,
        tool: ToolSpec,
        plan: CommandPlan,
        arguments: dict[str, Any],
        command: list[str],
        started_at: str,
    ) -> ToolOutput:
        try:
            if tool.id == "skill_search":
                query = str(arguments.get("query") or "")
                results = search_skills(
                    query=query,
                    max_results=int(arguments.get("max_results") or 5),
                    include_registry_skills=True,
                    registry=self.skill_registry,
                )
                payload = {"type": "skill_search_result", "query": query, "results": results}
                if not results:
                    # "The search returned nothing" is information: say which library was
                    # searched, that it found no match, and which names are closest, so
                    # the model can reword, pick a neighbour, or move on deliberately
                    # instead of reading an empty list as "there is nothing to learn"
                    # (C14).
                    payload["matched"] = 0
                    payload["closest"] = list(
                        closest_skill_names(query, registry=self.skill_registry, limit=3)
                    )
                    payload["note"] = (
                        "No Skill matched this query. The list above is the closest by "
                        "declared applicability; reword the query, load a neighbour, or "
                        "say in your next action what capability you are missing."
                    )
            elif tool.id == "skill_load":
                payload = {
                    "type": "skill_load_result",
                    "skill": load_skill_by_name(
                        name=_required(arguments, "name"),
                        include_registry_skills=True,
                        registry=self.skill_registry,
                    ),
                }
            elif tool.id == "skill_unload":
                payload = {
                    "type": "skill_unload_result",
                    "name": _required(arguments, "name"),
                    "unloaded": True,
                }
            elif tool.id == "skill_suggest":
                payload = {
                    "type": "skill_suggest_result",
                    "results": suggest_skills(
                        query=str(arguments.get("query") or ""),
                        findings=[str(item) for item in arguments.get("findings", ())],
                        max_results=int(arguments.get("max_results") or 5),
                        registry=self.skill_registry,
                    ),
                }
            elif tool.id == "skill_chain":
                payload = {
                    "type": "skill_chain_result",
                    "results": chain_skills(
                        names=[str(item) for item in arguments.get("names", ())],
                        query=str(arguments.get("query") or ""),
                        max_results=int(arguments.get("max_results") or 8),
                        registry=self.skill_registry,
                    ),
                }
            else:
                raise ToolExecutionError(f"Unsupported skill memory tool: {tool.id}")
            status = "success"
            returncode = 0
            stdout = json_dumps(payload)
            stderr = ""
        except (FileNotFoundError, ToolExecutionError, ValueError) as exc:
            status = "failed"
            returncode = 1
            stdout = ""
            stderr = str(exc)

        stdout_path = self.evidence_store.write_tool_artifact(tool.id, "stdout", stdout, suffix="json")
        stderr_path = self.evidence_store.write_tool_artifact(tool.id, "stderr", stderr)
        findings = _findings_with_failure_feedback(
            tool,
            stdout,
            stderr,
            arguments,
            status=status,
            returncode=returncode,
            command=command,
            artifact_paths=[str(stdout_path), str(stderr_path)],
            cwd=plan.cwd,
        )
        output = ToolOutput(
            tool_id=tool.id,
            command=tuple(command),
            status=status,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            ended_at=utc_now_iso(),
            artifact_paths=(str(stdout_path), str(stderr_path)),
            parsed_findings=tuple(findings),
            summary=_summary_with_failure_class(tool.id, status, stdout, stderr),
            request_arguments=_redacted_arguments(arguments, tool=tool),
        )
        self.evidence_store.record_tool_output(output)
        return output

    def _execute_knowledge_memory(
        self,
        tool: ToolSpec,
        plan: CommandPlan,
        arguments: dict[str, Any],
        command: list[str],
        started_at: str,
    ) -> ToolOutput:
        try:
            results = search_knowledge(
                query=str(arguments.get("query") or ""),
                max_results=int(arguments.get("max_results") or 5),
                include_untrusted=_truthy(arguments.get("include_untrusted", False)),
                include_expired=_truthy(arguments.get("include_expired", False)),
            )
            payload = {"type": "knowledge_search_result", "results": results}
            status = "success"
            returncode = 0
            stdout = json_dumps(payload)
            stderr = ""
        except (FileNotFoundError, ToolExecutionError, ValueError) as exc:
            status = "failed"
            returncode = 1
            stdout = ""
            stderr = str(exc)

        stdout_path = self.evidence_store.write_tool_artifact(tool.id, "stdout", stdout, suffix="json")
        stderr_path = self.evidence_store.write_tool_artifact(tool.id, "stderr", stderr)
        findings = _findings_with_failure_feedback(
            tool,
            stdout,
            stderr,
            arguments,
            status=status,
            returncode=returncode,
            command=command,
            artifact_paths=[str(stdout_path), str(stderr_path)],
            cwd=plan.cwd,
        )
        output = ToolOutput(
            tool_id=tool.id,
            command=tuple(command),
            status=status,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            ended_at=utc_now_iso(),
            artifact_paths=(str(stdout_path), str(stderr_path)),
            parsed_findings=tuple(findings),
            summary=_summary_with_failure_class(tool.id, status, stdout, stderr),
            request_arguments=_redacted_arguments(arguments, tool=tool),
        )
        self.evidence_store.record_tool_output(output)
        return output

    def _execute_metasploit_rpc(
        self,
        tool: ToolSpec,
        fallback_command: list[str],
        arguments: dict[str, Any],
        started_at: str,
    ) -> ToolOutput:
        rpc_config = MetasploitRPCConfig.from_env(timeout_seconds=tool.timeout_seconds)
        if tool.id == "metasploit_workspace_state":
            script = "rpc.workspace_state"
            redacted_script = script
            command = ("metasploit-rpc", rpc_config.url, "workspace_state")
        elif tool.id == "metasploit_module_search":
            script = f"rpc.module.search {arguments.get('query') or ''}"
            redacted_script = script
            command = ("metasploit-rpc", rpc_config.url, "module.search", str(arguments.get("query") or ""))
        elif tool.id in {"metasploit_module_info", "metasploit_module_options"}:
            script = f"rpc.module.info {arguments.get('module') or ''}"
            redacted_script = script
            command = ("metasploit-rpc", rpc_config.url, "module.info", str(arguments.get("module") or ""))
        else:
            script = extract_msfconsole_script(fallback_command)
            redacted_script = redact_metasploit_script(script)
            command = ("metasploit-rpc", rpc_config.url, "console.write", redacted_script)

        rpc_state: dict[str, Any] = {
            "kind": "rpc_attempt",
            "tool_id": tool.id,
            "module": str(arguments.get("module") or ""),
            "target": str(arguments.get("target") or arguments.get("rhosts") or ""),
            "rport": str(arguments.get("rport") or ""),
            "workspace": rpc_config.workspace,
            "rpc": rpc_config.sanitized(),
            "fallback_command": fallback_command,
            "script": redacted_script,
        }
        try:
            client = MetasploitRPCClient(rpc_config, cancellation=self.cancellation)
            if tool.id == "metasploit_workspace_state":
                result = client.read_workspace_state()
            elif tool.id == "metasploit_module_search":
                result = client.search_modules(str(arguments.get("query") or ""), max_results=int(arguments.get("max_results") or 20))
            elif tool.id in {"metasploit_module_info", "metasploit_module_options"}:
                result = client.module_info(str(arguments.get("module") or ""))
            else:
                result = client.run_console_script(script, timeout_seconds=tool.timeout_seconds)
            raw_stdout = redact_text(result.stdout)
            stdout = clean_metasploit_output(raw_stdout)
            stderr = redact_text(result.stderr)
            status = result.status
            returncode = result.returncode
            rpc_state.update(
                {
                    "kind": "rpc_result" if status == "success" else "rpc_error",
                    "status": status,
                    "returncode": returncode,
                    "script": redact_metasploit_script(result.command_script),
                    "state": result.rpc_state,
                }
            )
        except MetasploitRPCCancelled as exc:
            stdout = ""
            stderr = redact_text(str(exc))
            status = "cancelled"
            returncode = None
            rpc_state.update(
                {
                    "kind": "rpc_cancelled",
                    "status": status,
                    "error": stderr,
                }
            )
        except MetasploitRPCError as exc:
            fallback_error = redact_text(str(exc))
            stdout = ""
            stderr = fallback_error
            status = "failed"
            returncode = 1
            rpc_state.update({"kind": "rpc_error", "status": status, "error": stderr})
            if fallback_command:
                try:
                    resolved_binary = resolve_binary_path(fallback_command[0]) or shutil.which(fallback_command[0])
                    if not resolved_binary:
                        raise ToolExecutionError(f"Binary not found: {fallback_command[0]}")
                    completed = _run_subprocess_cancellable(
                        [resolved_binary, *fallback_command[1:]],
                        timeout=_effective_tool_timeout(tool, arguments),
                        cancellation=self.cancellation,
                    )
                    stdout = clean_metasploit_output(redact_text(completed.stdout))
                    stderr_console = redact_text(completed.stderr)
                    stderr = clean_metasploit_output(stderr_console)
                    status = "success" if completed.returncode == 0 else "failed"
                    returncode = completed.returncode
                    command = tuple(fallback_command)
                    rpc_state.update(
                        {
                            "kind": "rpc_unavailable_console_fallback",
                            "status": status,
                            "returncode": returncode,
                            "fallback_error": fallback_error,
                            "console_command": list(fallback_command),
                        }
                    )
                    if status == "failed" and stderr_console:
                        stderr = f"{fallback_error}\nconsole fallback: {stderr_console}"
                except ToolExecutionCancelled as fallback_exc:
                    stderr = str(fallback_exc.reason)
                    status = "cancelled"
                    returncode = None
                    rpc_state.update(
                        {
                            "kind": "rpc_cancelled_console_fallback",
                            "status": status,
                            "fallback_error": fallback_error,
                            "console_command": list(fallback_command),
                        }
                    )
                except (ToolExecutionError, subprocess.TimeoutExpired, OSError) as fallback_exc:
                    stderr = f"{fallback_error}\nconsole fallback also failed: {fallback_exc}"
                    status = "failed"
                    returncode = 1
                    rpc_state["fallback_error_detail"] = redact_text(str(fallback_exc))

        artifact_paths = []
        stdout_path = self.evidence_store.write_tool_artifact(tool.id, "rpc.stdout", stdout)
        stderr_path = self.evidence_store.write_tool_artifact(tool.id, "rpc.stderr", stderr)
        artifact_paths.extend([str(stdout_path), str(stderr_path)])
        if status == "success" and "raw_stdout" in locals() and raw_stdout != stdout:
            raw_stdout_path = self.evidence_store.write_tool_artifact(tool.id, "rpc.raw.stdout", raw_stdout)
            artifact_paths.append(str(raw_stdout_path))

        parsed_findings = tuple(
            _findings_with_failure_feedback(
                tool,
                stdout,
                stderr,
                arguments,
                status=status,
                returncode=returncode,
                command=list(command),
                artifact_paths=artifact_paths,
                cwd=None,
            )
        )
        rpc_state["parsed_findings"] = list(parsed_findings)
        if tool.id == "metasploit_check":
            rpc_state["check_result"] = next(
                (dict(item) for item in parsed_findings if item.get("type") == "metasploit_check_result"),
                None,
            )
        if tool.id == "metasploit_exploit":
            rpc_state["session_result"] = next(
                (dict(item) for item in parsed_findings if item.get("type") == "metasploit_session"),
                None,
            )
        if self.session_store is not None:
            self.session_store.write_metasploit_state(rpc_state)

        output = ToolOutput(
            tool_id=tool.id,
            command=command,
            status=status,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            started_at=started_at,
            ended_at=utc_now_iso(),
            artifact_paths=tuple(artifact_paths),
            parsed_findings=parsed_findings,
            summary=_summarize(stdout, stderr),
            request_arguments=_redacted_arguments(arguments, tool=tool),
        )
        self.evidence_store.record_tool_output(output)
        return output


def _blocked_output(tool: ToolSpec, call: ToolCall, reason: str) -> ToolOutput:
    now = utc_now_iso()
    return ToolOutput(
        tool_id=tool.id,
        command=(),
        status="blocked",
        returncode=None,
        stdout="",
        stderr=reason,
        started_at=now,
        ended_at=now,
        summary=f"Blocked: {reason}",
        request_arguments=_redacted_arguments(call.arguments, tool=tool),
    )


def _display_command(plan: CommandPlan) -> list[str]:
    command = list(plan.display_argv or plan.argv)
    if plan.stdin:
        lines = [line for line in plan.stdin.splitlines() if line.strip()]
        command.extend(["<stdin>", f"{len(lines)} line(s)"])
    return command


def _parse_tool_findings(tool: ToolSpec, stdout: str, stderr: str, arguments: dict[str, Any]) -> list[dict[str, Any]]:
    findings = parse_tool_output(tool.id, stdout, stderr, tool.output_parser)
    return attach_request_context(findings, tool_id=tool.id, arguments=arguments)


def _findings_with_failure_feedback(
    tool: ToolSpec,
    stdout: str,
    stderr: str,
    arguments: dict[str, Any],
    *,
    status: str,
    returncode: int | None,
    command: list[str],
    artifact_paths: list[str],
    cwd: str | None,
) -> list[dict[str, Any]]:
    findings = _parse_tool_findings(tool, stdout, stderr, arguments)
    feedback = _tool_exec_failure_feedback(
        tool,
        stdout,
        stderr,
        arguments,
        status=status,
        returncode=returncode,
        command=command,
        artifact_paths=artifact_paths,
        cwd=cwd,
    )
    if feedback:
        findings.append(feedback)
    return findings


def _tool_exec_failure_feedback(
    tool: ToolSpec,
    stdout: str,
    stderr: str,
    arguments: dict[str, Any],
    *,
    status: str,
    returncode: int | None,
    command: list[str],
    artifact_paths: list[str],
    cwd: str | None,
) -> dict[str, Any] | None:
    if status in {"success", "dry_run"}:
        return None
    failure_class = _tool_failure_class(tool.id, status, stdout, stderr)
    stdout_preview = _head_lines(stdout, max_lines=12, max_chars=2000)
    stderr_preview = _head_lines(stderr, max_lines=12, max_chars=2000)
    payload = {
        "type": "tool_exec_failure_feedback",
        "tool_id": tool.id,
        "status": status,
        "returncode": returncode,
        "failure_class": failure_class,
        "cwd": str(cwd or Path.cwd().resolve()),
        "command_preview": " ".join(str(part) for part in command)[:1000],
        "stdout_preview": stdout_preview,
        "stderr_preview": stderr_preview,
        "artifact_paths": list(artifact_paths)[:6],
        "retry_policy": (
            "This is tool/script/channel failure feedback. Repair the command, artifact path, dependency, quoting, "
            "timeout, or listener setup and retry in the same focus/proof loop when appropriate; do not count this "
            "as target attack-path exhaustion by itself."
        ),
        "repair_guidance": _failure_repair_guidance(
            failure_class,
            tool.id,
            arguments,
            # a timeout advice that does not know the budget it exceeded is
            # just "try harder"; carry the numbers the harness itself imposed.
            effective_timeout=_effective_tool_timeout(tool, arguments),
            timeout_cap=_tool_max_timeout(tool),
        ),
    }
    return payload


def _tool_failure_class(tool_id: str, status: str, stdout: str, stderr: str) -> str:
    text = f"{stderr}\n{stdout}".lower()
    if status == "missing_binary" or any(
        token in text
        for token in (
            "command not found",
            "failed to run command",
            "not recognized as an internal or external command",
            "externally-managed-environment",
        )
    ):
        return "dependency_missing"
    if (
        "can't open file" in text
        or "no such file or directory" in text
        or "path is not a directory" in text
        or "does not exist" in text
        or "not found:" in text
    ):
        return "file_not_found"
    if "traceback (most recent call last)" in text:
        return "script_traceback"
    if "syntaxerror" in text:
        return "script_traceback" if tool_id == "python_probe_runner" or "python" in text else "shell_syntax_error"
    if any(token in text for token in ("syntax error", "unterminated quoted string", "unexpected eof", "unexpected token")):
        return "shell_syntax_error"
    if status == "timeout":
        if any(token in text for token in ("password", "username", "github", "terminal prompt", "press", "enter", "continue", "waiting")):
            return "timeout_interactive"
        return "timeout_interactive" if tool_id in {"kali_bash_exec", "local_shell_command", "python_probe_runner"} else "timeout"
    if any(token in text for token in ("different run directory", "outside approved", "artifact write path", "local path is outside")):
        return "path_mismatch"
    return status or "tool_failure"


def _failure_repair_guidance(
    failure_class: str,
    tool_id: str,
    arguments: dict[str, Any],
    *,
    effective_timeout: int | None = None,
    timeout_cap: int | None = None,
) -> list[str]:
    base = [
        "Inspect the stdout/stderr previews and artifact_paths before switching attack surfaces.",
        # C10: the payload carries a starting kit, not the whole registry, so "the tool
        # is missing or wrong" has to lead to the discovery call by name -- otherwise
        # the model falls back to hand-rolling a shell command and the registry is
        # never reached.
        "If the job needs a capability this tool does not have, call tool_search with a "
        "short description of the capability (e.g. \"parameter discovery\", \"TLS "
        "certificate\", \"smb enumeration\") -- index rows come back, tool_detail gives "
        "the exact arguments, tool_call runs it.",
    ]
    if failure_class == "dependency_missing":
        return base + [
            "Use tool_inventory_query or kali_bash_exec 'which <binary> || <package-manager install/check>' to confirm the dependency.",
            "If install is needed, use the project virtualenv for Python packages and noninteractive package commands.",
            "Do not treat missing local dependency as L3 validation or target resistance.",
        ]
    if failure_class in {"file_not_found", "path_mismatch"}:
        return base + [
            "Use local_file_list/local_file_read to confirm the artifact path and current run directory.",
            "Prefer local_file_write_artifact and then pass the returned script_ref/artifact_relative_path to python_probe_runner or kali_bash_exec.",
            "Keep helper files inside artifacts/runs/<run_id>/artifacts; avoid parent artifacts/ paths from older runs.",
        ]
    if failure_class in {"script_traceback", "shell_syntax_error"}:
        return base + [
            "Patch the generated helper artifact instead of changing target paths.",
            "For unescaped quotes/newlines, write the script with local_file_write_artifact and execute the file rather than embedding code in JSON.",
            "If a shell command contains nested double quotes, JSON-escape them or move the logic into a script file.",
        ]
    if failure_class == "timeout_interactive":
        # the tool-level numbers first, then the generic options.  A timeout
        # is a statement about the *budget*, so the budget has to be in the text.
        numbers = (
            [
                f"{tool_id} ran past the {effective_timeout}s budget this call was given "
                f"(this tool's cap is {timeout_cap}s)."
            ]
            if effective_timeout
            else []
        )
        return base + numbers + [
            "Raise timeout_seconds (up to the cap) only if the stream shows progress; otherwise narrow the invocation "
            "so the same question fits the budget.",
            "Assume the command may be waiting for input or a foreground server; rerun with background=true, timeout_seconds, stdin, or noninteractive env.",
            "For long listeners, use kali_bash_exec background jobs and inspect them with kali_bash_status.",
            "Set GIT_TERMINAL_PROMPT=0, PIP_NO_INPUT=1, and other noninteractive flags when installing or cloning.",
        ]
    if failure_class == "timeout":
        numbers = (
            [
                f"{tool_id} ran past the {effective_timeout}s budget this call was given "
                f"(this tool's cap is {timeout_cap}s)."
            ]
            if effective_timeout
            else []
        )
        return base + numbers + [
            "If the stream shows progress, raise timeout_seconds within the cap or run the scan as a background job "
            "and poll it; if it shows no progress, treat this as \"this tool cannot answer inside the budget\" and "
            "use another capability for the same question.",
        ]
    return base + [
        f"Repair or replace the {tool_id} invocation with materially changed arguments if retrying.",
    ]


def _head_lines(text: str, *, max_lines: int, max_chars: int) -> str:
    lines = str(text or "").splitlines()
    preview = "\n".join(lines[:max_lines])
    if len(lines) > max_lines:
        preview += f"\n...[{len(lines) - max_lines} more line(s)]"
    if len(preview) > max_chars:
        return preview[:max_chars] + "\n...[truncated]"
    return preview


def _summary_with_failure_class(tool_id: str, status: str, stdout: str, stderr: str) -> str:
    summary = _summarize(stdout, stderr)
    if status in {"success", "dry_run"}:
        return summary
    failure_class = _tool_failure_class(tool_id, status, stdout, stderr)
    prefix = f"{tool_id} failed ({failure_class})"
    return f"{prefix}: {summary}" if summary else prefix


def _subprocess_stdin_kwargs(stdin: str | None) -> dict[str, Any]:
    if stdin is None:
        return {"stdin": subprocess.DEVNULL}
    return {"input": stdin}


def _port_list(value: Any) -> list[int]:
    if value in (None, ""):
        return []
    values = value if isinstance(value, (list, tuple, set)) else str(value).split(",")
    ports: list[int] = []
    for item in values:
        try:
            port = int(str(item).strip())
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535 and port not in ports:
            ports.append(port)
    return ports[:20]


def _probe_tcp_port_states(host: str, ports: list[int], *, timeout_seconds: float) -> list[dict[str, Any]]:
    states: list[dict[str, Any]] = []
    for port in ports:
        state = "closed"
        error = ""
        try:
            with socket.create_connection((host, port), timeout=timeout_seconds):
                state = "open"
        except TimeoutError as exc:
            state = "filtered"
            error = str(exc)
        except OSError as exc:
            state = "closed"
            error = str(exc)
        states.append(
            {
                "host": host,
                "port": int(port),
                "protocol": "tcp",
                "state": state,
                "service": "unknown",
                "error": error[:240],
            }
        )
    return states


def _format_activemq_port_states(label: str, states: list[dict[str, Any]]) -> str:
    lines = [f"NETSEC_PORT_CHECK_{label}"]
    for item in states:
        lines.append(
            f"{item.get('host')} {item.get('port')}/{item.get('protocol', 'tcp')} "
            f"{item.get('state')} {item.get('service', 'unknown')}"
        )
    return "\n".join(lines)


def _redacted_arguments(arguments: dict[str, Any], *, tool: ToolSpec | None = None) -> dict[str, Any]:
    redacted = redact_secrets(dict(arguments))
    if not isinstance(redacted, dict):
        return {}
    if tool is not None and tool.id in {"target_shell_command", "local_shell_command", "kali_bash_exec"} and isinstance(arguments.get("command"), str):
        redacted["command"] = _redact_shell_command(str(arguments["command"]), tool.policy)
    if tool is not None:
        for key in ("extra_args", "advanced_args", "argv"):
            if key not in arguments:
                continue
            value = arguments.get(key)
            if isinstance(value, str):
                redacted[key] = _redact_shell_command(value, tool.policy)
            elif isinstance(value, (list, tuple)):
                redacted[key] = _redact_command_args([str(item) for item in value], tool.policy)
    return redacted


def _not_implemented_output(tool: ToolSpec, call: ToolCall) -> ToolOutput:
    now = utc_now_iso()
    return ToolOutput(
        tool_id=tool.id,
        command=(),
        status="not_implemented",
        returncode=None,
        stdout="",
        stderr=f"No executor adapter implemented yet for {tool.id}.",
        started_at=now,
        ended_at=now,
        summary=f"{tool.id} is visible to the model but needs an adapter before execution.",
        request_arguments=_redacted_arguments(call.arguments, tool=tool),
    )


def _build_nmap_host_discovery(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    timing = _safe_nmap_timing(args.get("timing"), default="T4")
    return _nmap_host_discovery_command(
        _required(args, "target"),
        timing=timing,
        max_retries=_bounded_int(args.get("max_retries"), default=1, minimum=1, maximum=5),
        host_timeout=_safe_nmap_duration(args.get("host_timeout"), default="15s"),
    )


def _build_nmap_service_scan(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    command = ["nmap"]
    ports = args.get("ports")
    if ports:
        command.extend(["-p", _csv(ports)])
    else:
        command.extend(["-p", "-", "--open"])
    if args.get("service_detection", True):
        command.append("-sV")
    if args.get("default_scripts", False):
        command.append("-sC")
    command.extend(["-oX", "-"])
    command.append(_required(args, "target"))
    return command


def _build_nmap_scan(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    profile = _normalize_nmap_profile(args.get("scan_profile"))
    target = _required(args, "target")
    command = ["nmap"]
    timing = str(args.get("timing") or "").strip().upper()
    if timing:
        if timing not in {"T0", "T1", "T2", "T3", "T4"}:
            raise ToolExecutionError("timing must be one of T0, T1, T2, T3, T4")
        command.append(f"-{timing}")

    if profile == "host_discovery":
        return _nmap_host_discovery_command(
            target,
            timing=timing or "T4",
            max_retries=_bounded_int(args.get("max_retries"), default=1, minimum=1, maximum=5),
            host_timeout=_safe_nmap_duration(args.get("host_timeout"), default="15s"),
        )
    if profile == "top_ports":
        top_ports = _bounded_int(args.get("top_ports"), default=100, minimum=1, maximum=1000)
        command.extend(["--top-ports", str(top_ports), "-sV", "--open"])
    elif profile == "full_tcp":
        command.extend(["-p", "-", "--open", "-sV"])
    elif profile == "udp_light":
        top_ports = _bounded_int(args.get("top_ports"), default=25, minimum=1, maximum=100)
        command.extend(["-sU", "--top-ports", str(top_ports)])
    elif profile == "service_version":
        ports = args.get("ports")
        if ports:
            command.extend(["-p", _csv(ports)])
        command.extend(["-sV", "--version-light"])
    elif profile == "safe_scripts":
        ports = args.get("ports")
        if ports:
            command.extend(["-p", _csv(ports)])
        command.extend(["-sV", "--script", "default,safe"])
    elif profile == "targeted_scripts":
        ports = args.get("ports")
        scripts = args.get("scripts")
        if not ports:
            raise ToolExecutionError("targeted_scripts requires ports")
        if not scripts:
            raise ToolExecutionError("targeted_scripts requires scripts")
        command.extend(["-p", _csv(ports), "-sV", "--script", _safe_nmap_scripts(scripts)])
    else:
        raise ToolExecutionError(
            "scan_profile must be one of host_discovery, top_ports, full_tcp, udp_light, "
            "service_version, safe_scripts, targeted_scripts"
        )

    extra_args = args.get("extra_args") or []
    if extra_args:
        command.extend(_safe_nmap_extra_args(extra_args))
    command.extend(["-oX", "-", target])
    return command


def _build_nmap_ping_sweep(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    timing = _safe_nmap_timing(args.get("timing"), default="T4")
    return _nmap_host_discovery_command(
        _required(args, "target"),
        timing=timing,
        max_retries=_bounded_int(args.get("max_retries"), default=1, minimum=1, maximum=5),
        host_timeout=_safe_nmap_duration(args.get("host_timeout"), default="15s"),
    )


def _nmap_host_discovery_command(
    target: str,
    *,
    timing: str = "T4",
    max_retries: int = 1,
    host_timeout: str = "15s",
) -> list[str]:
    return [
        "nmap",
        "-n",
        "-sn",
        f"-{timing}",
        "--max-retries",
        str(max_retries),
        "--host-timeout",
        host_timeout,
        target,
    ]


def _build_arp_scan_discovery(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    command = ["arp-scan", "--plain", "--ignoredups"]
    if args.get("interface"):
        command.extend(["--interface", str(args["interface"])])
    target = str(args.get("target") or "localnet")
    command.append(target)
    return command


def _build_fping_sweep(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    return ["fping", "-a", "-g", _required(args, "target")]


def _build_rustscan_fast_ports(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    command = ["rustscan", "-a", _required(args, "target"), "--ulimit", "5000"]
    if args.get("rate_limit"):
        command.extend(["-b", str(args["rate_limit"])])
    return command


def _build_fscan_intranet_enum(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    args = _apply_tool_defaults(tool, args)
    target = _required(args, "target")
    command = ["fscan", "-h", target, "-silent", "-nocolor", "-json", "-no"]
    if args.get("ports"):
        command.extend(["-p", _csv(args["ports"])])
    mode = str(args.get("mode") or "all").strip().lower()
    allowed_modes = {
        "all",
        "web",
        "smb",
        "ssh",
        "rdp",
        "winrm",
        "mysql",
        "mssql",
        "postgres",
        "postgresql",
        "redis",
        "mongodb",
        "ftp",
    }
    if mode and mode in allowed_modes:
        command.extend(["-m", mode])
    if args.get("disable_bruteforce") is True:
        command.append("-nobr")
    if args.get("no_ping"):
        command.append("-np")
    username = str(args.get("username") or "").strip()
    if username:
        command.extend(["-user", username])
    password = str(args.get("password") or "").strip()
    password_ref = str(args.get("password_ref") or "").strip()
    if password_ref:
        try:
            password = resolve_secret_ref(password_ref)
        except CredentialResolutionError as exc:
            raise ToolExecutionError(str(exc)) from exc
    if password:
        command.extend(["-pwd", password])
    hash_value = str(args.get("ntlm_hash") or "").strip()
    if hash_value:
        command.extend(["-hash", hash_value])
    redis_public_key = str(args.get("redis_public_key") or "").strip()
    if redis_public_key:
        command.extend(["-rf", redis_public_key])
    extra_args = args.get("extra_args") or args.get("advanced_args") or []
    if extra_args:
        command.extend(_fscan_extra_args(extra_args))
    return CommandPlan(argv=command, display_argv=_redact_command_args(command, tool.policy))


def _build_curl_http_probe(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    args = apply_credential_candidate(args, service=str(args.get("service") or "http"))
    method = str(args.get("method", "GET")).upper()
    connect_timeout = _bounded_timeout_arg(args.get("connect_timeout_seconds") or args.get("connect_timeout"), default=5, minimum=1, maximum=20)
    max_time = _bounded_timeout_arg(
        args.get("http_timeout_seconds")
        or args.get("timeout_seconds")
        or args.get("max_time"),
        default=15,
        minimum=3,
        maximum=45,
    )
    command = ["curl", "-i", "-sS", "-L", "--connect-timeout", str(connect_timeout), "--max-time", str(max_time)]
    # ``-X HEAD`` changes only the request verb; curl still expects a response
    # body and reports transfer error 18 when the server closes after headers.
    # ``-I`` installs curl's proper HEAD semantics and suppresses the body.
    command.extend(["-I"] if method == "HEAD" else ["-X", method])
    display_command = list(command)
    headers = args.get("headers") or {}
    if isinstance(headers, dict):
        for key, value in headers.items():
            command.extend(["-H", f"{key}: {value}"])
            display_command.extend(["-H", f"{key}: {value}"])
    cookie = str(args.get("cookie") or "").strip()
    if cookie:
        command.extend(["-H", f"Cookie: {cookie}"])
        display_command.extend(["-H", "Cookie: <redacted>"])
    cookie_jar = str(args.get("cookie_jar") or "").strip()
    if cookie_jar:
        _require_agent_cookie_jar_path(cookie_jar)
        command.extend(["-b", cookie_jar])
        display_command.extend(["-b", cookie_jar])
    multipart_fields = args.get("multipart_fields") or {}
    multipart_file = args.get("multipart_file") or {}
    has_multipart = bool(multipart_fields or multipart_file)
    body = str(args.get("body") or "")
    if body and has_multipart:
        raise ToolExecutionError("curl_http_probe cannot combine body with multipart form fields")
    if multipart_fields and not isinstance(multipart_fields, dict):
        raise ToolExecutionError("multipart_fields must be a string map")
    if multipart_file and not isinstance(multipart_file, dict):
        raise ToolExecutionError("multipart_file must be an object")
    for key, value in multipart_fields.items():
        if not re.fullmatch(r"[A-Za-z0-9_\[\]-]+", str(key)):
            raise ToolExecutionError("multipart_fields contains an unsupported field name")
        command.extend(["--form-string", f"{key}={value}"])
        display_command.extend(["--form-string", f"{key}=<redacted>"])
    multipart_stdin: str | None = None
    if multipart_file:
        field_name = str(multipart_file.get("name") or multipart_file.get("field") or "").strip()
        filename = str(multipart_file.get("filename") or "").strip()
        content = str(multipart_file.get("content") or "")
        content_path = str(multipart_file.get("path") or "").strip()
        if content_path:
            if not is_agent_owned_file_path(content_path):
                raise ToolExecutionError(
                    "multipart_file path must point inside artifacts/ or tmp/"
                )
            try:
                content = Path(content_path).read_text(
                    encoding="utf-8",
                    errors="replace",
                )
            except OSError as exc:
                raise ToolExecutionError(
                    f"multipart_file path cannot be read: {exc}"
                ) from exc
        content_type = str(multipart_file.get("content_type") or "application/octet-stream").strip()
        if not re.fullmatch(r"[A-Za-z0-9_\[\]-]+", field_name):
            raise ToolExecutionError("multipart_file name contains unsupported characters")
        if not filename or not re.fullmatch(r"[A-Za-z0-9_.-]+", filename):
            raise ToolExecutionError("multipart_file filename must be a safe basename")
        if not re.fullmatch(r"[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+", content_type):
            raise ToolExecutionError("multipart_file content_type is invalid")
        command.extend(
            ["--form", f"{field_name}=@-;filename={filename};type={content_type}"]
        )
        display_command.extend(
            ["--form", f"{field_name}=<stdin>;filename={filename};type={content_type}"]
        )
        multipart_stdin = content
    if body:
        body_type = str(args.get("body_type") or "raw").strip().lower()
        if body_type == "json":
            command.extend(["-H", "Content-Type: application/json"])
            display_command.extend(["-H", "Content-Type: application/json"])
        command.extend(["--data", body])
        display_command.extend(["--data", "<redacted>"])
    auth_mode = str(args.get("auth_mode") or "").strip().lower()
    has_explicit_session = bool(cookie or cookie_jar)
    if (
        auth_mode
        and auth_mode not in {"none", "anonymous"}
        and not has_explicit_session
    ):
        username = str(args.get("username") or "").strip()
        password_ref = str(args.get("password_ref") or "").strip()
        if not username:
            raise ToolExecutionError("curl_http_probe credential mode requires username")
        try:
            password = resolve_secret_ref(password_ref)
        except CredentialResolutionError as exc:
            raise ToolExecutionError(str(exc)) from exc
        command.extend(["--user", f"{username}:{password}"])
        display_command.extend(["--user", f"{username}:<redacted>"])
    url = _required(args, "url")
    command.append(url)
    display_command.append(url)
    return CommandPlan(argv=command, display_argv=display_command, stdin=multipart_stdin)


def _require_agent_cookie_jar_path(path: str) -> None:
    """Allow cookie replay only from Agent-owned jar paths.

    A cookie jar is a local file read; restricting it to artifacts/tmp keeps
    the replay channel from reading arbitrary operator files.
    """

    if not is_agent_cookie_jar_path(path):
        raise ToolExecutionError(
            "cookie_jar must live under artifacts/ or tmp/ so replay only reads Agent-owned cookie jars"
        )


def _build_webshell_probe(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    url = _required(args, "url")
    method = str(args.get("method") or "GET").upper()
    payload = str(args.get("payload") or "")
    command = ["curl", "-sS", "-i", "--max-time", "30", "-X", method, url]
    headers = args.get("headers") or {}
    if isinstance(headers, dict):
        for key, value in headers.items():
            command.extend(["-H", f"{key}: {value}"])
    cookie = str(args.get("cookie") or "").strip()
    if cookie:
        command.extend(["-H", f"Cookie: {cookie}"])
    cookie_jar = str(args.get("cookie_jar") or "").strip()
    if cookie_jar:
        _require_agent_cookie_jar_path(cookie_jar)
        command.extend(["-b", cookie_jar])
    if payload:
        command.extend(["--data", payload])
    return CommandPlan(argv=command, display_argv=_redact_command_args(command, tool.policy))


def _build_proxy_request(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    url = _required(args, "url")
    proxy = _required(args, "proxy")
    method = str(args.get("method") or "GET").upper()
    command = ["curl", "-sS", "-i", "--max-time", "45", "-x", proxy, "-X", method, url]
    return CommandPlan(argv=command, display_argv=_redact_command_args(command, tool.policy))


def _build_browser_verify(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    url = _required(args, "url")
    script = args.get("script")
    helper = Path(__file__).resolve().parents[2] / "services" / "web-intel-agent" / "netsec_web_intel_agent" / "browser_verify.py"
    command = [sys.executable, str(helper), "--url", url]
    if script:
        command.extend(["--script", json.dumps(script, ensure_ascii=False)])
    load_jar = str(args.get("load_cookie_jar_path") or args.get("cookie_jar_path") or "").strip()
    if load_jar:
        _require_agent_cookie_jar_path(load_jar)
        command.extend(["--load-cookie-jar", load_jar])
    save_jar = str(args.get("cookie_jar_save_path") or "").strip()
    if save_jar:
        _require_agent_cookie_jar_path(save_jar)
        command.extend(["--cookie-jar-save", save_jar])
    return CommandPlan(argv=command, display_argv=_redact_command_args(command, tool.policy))


def _build_browser_challenge_solve(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    url = _required(args, "url")
    helper = Path(__file__).resolve().parents[2] / "services" / "web-intel-agent" / "netsec_web_intel_agent" / "browser_verify.py"
    max_wait = _bounded_int(
        args.get("max_wait_seconds"),
        default=15,
        minimum=3,
        maximum=45,
    )
    command = [sys.executable, str(helper), "--url", url, "--mode", "challenge", "--challenge-wait", str(max_wait)]
    cookie_jar = str(args.get("cookie_jar_path") or "").strip()
    if cookie_jar:
        _require_agent_cookie_jar_path(cookie_jar)
        command.extend(["--cookie-jar", cookie_jar])
    load_jar = str(args.get("load_cookie_jar_path") or "").strip()
    if load_jar:
        _require_agent_cookie_jar_path(load_jar)
        command.extend(["--load-cookie-jar", load_jar])
    screenshot = str(args.get("screenshot") or "").strip()
    if screenshot:
        command.extend(["--screenshot", screenshot])
    return CommandPlan(argv=command, display_argv=_redact_command_args(command, tool.policy))


def _build_hydra_wordlist_brute(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    target = _required(args, "target")
    service = str(args.get("service") or "ssh")
    user_list = _required(args, "user_list")
    pass_list = _required(args, "pass_list")
    threads = max(1, min(32, int(args.get("threads") or 4)))
    command = ["hydra", "-L", user_list, "-P", pass_list, "-t", str(threads), target, service]
    return CommandPlan(argv=command, display_argv=_redact_command_args(command, tool.policy))


def _bounded_timeout_arg(value: Any, *, default: int, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = default
    return max(minimum, min(maximum, parsed))


def _build_whatweb_fingerprint(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    command = ["whatweb", "--color=never"]
    aggression = args.get("aggression")
    if aggression and str(aggression).isdigit():
        command.extend(["-a", str(aggression)])
    command.append(_required(args, "url"))
    return command


def _httpx_header_args(args: dict[str, Any]) -> list[str]:
    """Normalize model-supplied headers into ``-H "Name: value"`` strings.

    Models frequently pass headers as a dict, a list of "Name: value"
    strings, or a list of dicts. httpx itself has no ``-headers`` flag, so
    without normalization the CLI fails with
    ``flag provided but not defined: -headers``.
    """
    raw = args.get("headers") or args.get("header") or []
    out: list[str] = []
    if isinstance(raw, dict):
        for key, value in raw.items():
            out.append(f"{key}: {value}")
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, dict):
                for key, value in item.items():
                    out.append(f"{key}: {value}")
            else:
                out.append(str(item))
    elif str(raw).strip():
        out.append(str(raw))
    return out


def _build_httpx_probe(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    command = [_binary(tool), "-silent", "-json", "-no-color"]
    # Tech detection downloads a .dit model on first run (huggingface.co).
    # Keep it explicitly off unless requested, so restricted networks never
    # hang the probe on a model download; pass the model's timeout through so
    # a slow dependency cannot exceed the requested probe budget.
    tech_detect = _truthy(args.get("tech_detect"))
    probes = args.get("probes")
    probe_text = str(probes) if probes else ""
    probe_parts = [str(part).strip() for part in probe_text.split() if str(part).strip()]
    # A model may pass probe flags like "-tech-detect" / "-td=true" instead of
    # the separate tech_detect argument.  Fold those into the single -td flag
    # so the command never carries contradictory td flags, then keep the
    # remaining probe flags in their requested order.
    for part in probe_parts:
        lowered = part.lower()
        if lowered in {"-tech-detect", "-td", "-td=true"}:
            tech_detect = True
        elif lowered == "-td=false":
            tech_detect = False
    # httpx has no -headers/-header flag; if the model put header flags in
    # probes (instead of the headers argument), drop the flag and its value so
    # the CLI never fails with "flag provided but not defined".
    filtered_parts: list[str] = []
    skip_next = False
    for part in probe_parts:
        lowered = part.lower()
        if lowered in {"-headers", "-header", "-hdrs"}:
            skip_next = True
            continue
        if skip_next and not lowered.startswith("-"):
            skip_next = False
            continue
        skip_next = False
        if lowered not in {"-tech-detect", "-td", "-td=true", "-td=false"}:
            filtered_parts.append(part)
    kept_probes = " ".join(filtered_parts)
    note = ""
    if tech_detect and _httpx_tech_detect_model_missing():
        tech_detect = False
        note = (
            "httpx tech-detect skipped: local .dit model is missing "
            f"({Path.home() / '.dit' / 'model.json'}); run with tech_detect=false "
            "or install the dit model before requesting fingerprints."
        )
    command.append("-td=true" if tech_detect else "-td=false")
    if not _truthy(args.get("follow_redirects", True)):
        command.append("-fr=false")
    cookie = str(args.get("cookie") or "").strip()
    if cookie:
        command.extend(["-H", f"Cookie: {cookie}"])
    for header in _httpx_header_args(args):
        command.extend(["-H", header])
    command.extend(
        [
            "-timeout",
            str(
                _bounded_int(
                    args.get("timeout_seconds") or args.get("timeout"),
                    default=tool.timeout_seconds,
                    minimum=3,
                    maximum=min(_tool_max_timeout(tool), 120),
                )
            ),
            "-retries",
            "0",
        ]
    )
    if kept_probes:
        command.extend(kept_probes.split())
    values = args.get("urls_or_hosts")
    if not values:
        raise ToolExecutionError("Missing required argument: urls_or_hosts")
    if not isinstance(values, (list, tuple)):
        values = [values]
    stdin = "\n".join(str(value).strip() for value in values if str(value).strip()) + "\n"
    return CommandPlan(argv=command, stdin=stdin, note=note or None)


def _httpx_tech_detect_model_missing() -> bool:
    """Return True when the local .dit fingerprint model is unavailable.

    httpx downloads this model from huggingface.co on first tech-detect run.
    On restricted/offline Kali networks that download hangs until the probe
    timeout, so the executor degrades to -td=false with an explicit note
    instead of burning a full probe timeout on the dependency.
    """

    return not (Path.home() / ".dit" / "model.json").is_file()


def _build_subfinder_passive(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    domain = _passive_enum_domain(args)
    return CommandPlan(argv=[_binary(tool), "-d", str(domain), "-silent", "-json"])


def _build_amass_passive(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    domain = _passive_enum_domain(args)
    # amass treats the -json value as a *file path*: "-" creates a file named
    # "-" and leaves stdout empty.  /dev/stdout streams JSONL lines to the
    # captured stdout on Kali (v3.x CLI; v4/v5 removed this flag and are
    # classified separately by the passive runner).
    return CommandPlan(argv=[_binary(tool), "enum", "-passive", "-d", str(domain), "-json", "/dev/stdout"])


def _build_nikto_web_scan(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    command = ["nikto", "-nointeractive", "-host", _required(args, "url")]
    if args.get("tuning"):
        command.extend(["-Tuning", str(args["tuning"])])
    return command


#: Safe default template scope for nuclei.  Without a selector the engine loads
#: and runs the *entire* template tree -- 13,619 templates in the deployed Kali
#: image -- which took longer than any adapter timeout and returned nothing
# (measured on the r11 run: three nuclei calls timed out at 91s / 102s / 189s,
#: all `rc=None`, all with `-no-stdin` already in the argv, so stdin was never
#: the cause).  The same target with this scope finishes in ~19s and returns
#: real findings (missing security headers, .gitignore/README disclosure,
#: technology fingerprints, cookie flags).
#:
#: The model may *narrow* this with an explicit `tags` argument; widening past it
#: is a policy decision, not a default, which is why the scope lives here and the
#: severity allowlist still comes from the tool policy.
_DEFAULT_NUCLEI_TEMPLATE_TAGS: tuple[str, ...] = ("tech", "exposure", "misconfig")


def _build_nuclei_safe_templates(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    command = [
        "nuclei",
        "-target",
        _required(args, "target"),
        "-jsonl",
        "-silent",
        "-duc",
        "-ni",
        "-no-stdin",
        "-retries",
        "0",
        "-timeout",
        "15",
        "-max-host-error",
        "5",
    ]
    severity = args.get("severity_allowlist")
    if not severity:
        severity = ["info", "low"]
    if severity:
        command.extend(["-severity", _csv(severity)])
    tags = args.get("tags")
    command.extend(["-tags", _csv(tags) if tags else _csv(list(_DEFAULT_NUCLEI_TEMPLATE_TAGS))])
    headers = args.get("headers")
    if headers:
        if isinstance(headers, dict):
            for header_key, header_value in headers.items():
                command.extend(["-H", f"{header_key}: {header_value}"])
        elif isinstance(headers, str):
            for line in str(headers).splitlines():
                if ":" in line:
                    command.extend(["-H", line.strip()])
    cookie = args.get("cookie")
    if cookie:
        command.extend(["-H", f"Cookie: {cookie}"])
    return command


def _build_searchsploit_lookup(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    query = _required(args, "query")
    command = ["searchsploit", "-s", query]
    if args.get("exact"):
        command = ["searchsploit", "-w", query]
    return command


def _build_skill_search(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    command = ["internal-skill-search", _required(args, "query")]
    if args.get("max_results"):
        command.extend(["--max-results", str(args["max_results"])])
    return CommandPlan(argv=command)


def _build_skill_load(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    return CommandPlan(argv=["internal-skill-load", _required(args, "name")])


def _build_skill_unload(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    return CommandPlan(argv=["internal-skill-unload", _required(args, "name")])


def _build_skill_suggest(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    command = ["internal-skill-suggest", str(args.get("query") or "current-state")]
    if args.get("max_results"):
        command.extend(["--max-results", str(args["max_results"])])
    return CommandPlan(argv=command)


def _build_skill_chain(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    names = [str(item) for item in args.get("names", ()) if str(item).strip()]
    command = ["internal-skill-chain", *names]
    if args.get("query"):
        command.extend(["--query", str(args["query"])])
    if args.get("max_results"):
        command.extend(["--max-results", str(args["max_results"])])
    return CommandPlan(argv=command)


def _build_knowledge_search(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    command = ["internal-knowledge-search", _required(args, "query")]
    if args.get("max_results"):
        command.extend(["--max-results", str(args["max_results"])])
    if _truthy(args.get("include_untrusted", False)):
        command.append("--include-untrusted")
    if _truthy(args.get("include_expired", False)):
        command.append("--include-expired")
    return CommandPlan(argv=command)


def _build_tool_inventory_query(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    _ = tool
    scope = str(args.get("scope") or "available").strip()
    return CommandPlan(argv=["internal-tool-inventory-query", scope])


def _build_burp_status(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    _ = tool, args
    return CommandPlan(argv=["burp-runtime", "status"])


def _build_burp_active_scan(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    _ = tool
    return CommandPlan(argv=["burp-runtime", "active-scan", _required(args, "url")])


def _build_burp_scan_status(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    _ = tool
    return CommandPlan(argv=["burp-runtime", "scan-status", _required(args, "scan_id")])


def _build_burp_findings(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    _ = tool
    return CommandPlan(argv=["burp-runtime", "findings", _required(args, "scan_id")])


def _build_tool_registration_propose(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    _ = tool
    return CommandPlan(argv=["internal-tool-registration-propose", _required(args, "binary")])


def _build_tool_registration_enable(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    _ = tool
    binary_or_id = str(args.get("binary") or args.get("tool_id") or "").strip()
    if not binary_or_id:
        raise ToolExecutionError("Missing required argument: binary or tool_id")
    return CommandPlan(argv=["internal-tool-registration-enable", binary_or_id])


def _build_credential_candidate_query(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    _ = tool
    service = str(args.get("service") or "all").strip() or "all"
    return CommandPlan(argv=["internal-credential-candidate-query", service])


def _build_local_shell_command(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    raw_command = _required(args, "command")
    stdin = str(args.get("stdin")) if args.get("stdin") is not None else None
    if _truthy(tool.policy.get("allow_shell_command", True)):
        _validate_local_shell_command_text(raw_command)
        return CommandPlan(
            argv=["sh", "-lc", raw_command],
            cwd=str(_resolve_local_cwd(args.get("cwd"))),
            stdin=stdin,
            display_argv=["sh", "-lc", _redact_shell_command(raw_command, tool.policy)],
        )
    argv = _safe_local_argv(raw_command, tool.policy)
    cwd = _resolve_local_cwd(args.get("cwd"))
    return CommandPlan(argv=argv, cwd=str(cwd), stdin=stdin)


def _build_kali_bash_exec(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    raw_command = _required(args, "command")
    _validate_local_shell_command_text(raw_command)
    session_id = _safe_session_id(str(args.get("session_id") or "default"))
    display_command = [
        "kali-bash",
        "exec",
        "--session",
        session_id,
        "--cwd",
        str(_resolve_local_cwd(args.get("cwd")) if args.get("cwd") else Path.cwd().resolve()),
    ]
    if _truthy(args.get("background")):
        display_command.append("--background")
    display_command.extend(["--", _redact_shell_command(raw_command, tool.policy)])
    return CommandPlan(argv=["kali-bash", "exec", session_id], display_argv=display_command)


def _rewrite_current_run_artifact_paths(command: str, *, run_dir: Path) -> str:
    """Make current-run artifact references valid from the persistent shell.

    Tool events expose repository-relative artifact URIs, while the persistent
    Kali shell starts in the run directory. Rewriting only the current run's
    prefix keeps the command scoped to evidence this run owns; references to
    another run are left untouched for the normal shell policy path.
    """

    run_prefix = f"artifacts/runs/{run_dir.name}/"
    if run_prefix not in command:
        return command
    # Rewrite only repository-relative occurrences. An absolute path already
    # contains this substring; replacing it produced
    # ``/repo//home/.../repo/artifacts/...`` and forced the Agent to recover
    # from a locally manufactured path error during r52.
    return re.sub(
        rf"(?<![\w./-]){re.escape(run_prefix)}",
        lambda _match: f"{run_dir.resolve()}/",
        command,
    )


def _materialize_multiline_interpreter_command(arguments: dict[str, Any], *, run_dir: Path, tool_id: str) -> dict[str, Any]:
    _ = tool_id
    command = str(arguments.get("command") or "")
    rewritten = _rewrite_multiline_python_dash_c(command, run_dir=run_dir)
    if rewritten is None:
        return arguments
    args = dict(arguments)
    args["command"] = rewritten
    args.setdefault("evidence_goal", "materialized multiline interpreter command for reliable execution")
    return args


def _rewrite_multiline_python_dash_c(command: str, *, run_dir: Path) -> str | None:
    parsed = _extract_python_dash_c_script(command)
    if parsed is None:
        return None
    prefix, python_bin, script, suffix = parsed
    script_dir = (run_dir / "artifacts" / "generated-scripts").resolve()
    script_dir.mkdir(parents=True, exist_ok=True)
    import hashlib

    digest = hashlib.sha1(command.encode("utf-8", errors="replace")).hexdigest()[:12]
    script_path = script_dir / f"inline-python-{digest}.py"
    script_path.write_text(script, encoding="utf-8", errors="replace")
    pieces = []
    if prefix.strip():
        pieces.append(prefix.strip())
    pieces.append(f"{shlex.quote(python_bin)} {shlex.quote(str(script_path))}")
    if suffix.strip():
        pieces.append(suffix.strip())
    return " ".join(pieces)


def _extract_python_dash_c_script(command: str) -> tuple[str, str, str, str] | None:
    text = str(command or "")
    match = re.search(r"(?P<prefix>^|.*?(?:&&|;)\s*)(?P<python>(?:[\w./-]*python3?|\.venv/bin/python))\s+-c\s+(?P<quote>['\"])", text, re.DOTALL)
    if not match:
        return None
    quote = match.group("quote")
    start = match.end()
    end = _find_multiline_python_script_end(text, start, quote)
    if end < 0:
        return None
    script = text[start:end]
    if "\n" not in script and len(script) < 300:
        return None
    suffix = text[end + 1 :]
    return match.group("prefix") or "", match.group("python"), script, suffix


def _find_multiline_python_script_end(text: str, start: int, quote: str) -> int:
    strict_end = _find_matching_shell_quote(text, start, quote)
    if strict_end >= 0:
        script = text[start:strict_end]
        suffix = text[strict_end + 1 :]
        # Normal shell quoting: prefer the strict match when it encloses a
        # multiline script and the tail looks like shell separators/options.
        if "\n" in script and _looks_like_shell_suffix(suffix):
            return strict_end
    # LLMs often put single quotes inside a single-quoted python -c body. In
    # that case the shell would split the command and large PoCs fail before
    # they ever reach Python. Treat the last quote as the wrapper and materialize
    # the whole body into a file.
    last = text.rfind(quote)
    if last > start and "\n" in text[start:last]:
        return last
    return strict_end


def _looks_like_shell_suffix(suffix: str) -> bool:
    stripped = str(suffix or "").strip()
    if not stripped:
        return True
    if "\n" in stripped:
        return False
    return stripped.startswith(("&&", ";", "|")) or re.fullmatch(r"(?:[A-Za-z0-9_./:-]+|\s)+", stripped) is not None


def _find_matching_shell_quote(text: str, start: int, quote: str) -> int:
    escaped = False
    for index in range(start, len(text)):
        char = text[index]
        if quote == '"' and char == "\\" and not escaped:
            escaped = True
            continue
        if char == quote and not escaped:
            return index
        escaped = False
    return -1


def _build_kali_bash_status(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    _ = tool
    session_id = _safe_session_id(str(args.get("session_id") or "default"))
    command = ["kali-bash", "status", "--session", session_id]
    if args.get("job_id"):
        command.extend(["--job", _safe_session_id(str(args["job_id"]))])
    return CommandPlan(argv=command)


def _build_kali_bash_kill(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    _ = tool
    return CommandPlan(argv=["kali-bash", "kill", "--job", _safe_session_id(_required(args, "job_id"))])


def _read_text_tail(path: Path, *, max_chars: int) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    if len(text) <= max_chars:
        return text
    return text[-max_chars:]


def _latest_job_for_session(jobs: dict[str, Any], session_id: str) -> dict[str, Any] | None:
    candidates: list[dict[str, Any]] = []
    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        if session_id and str(job.get("session_id") or "").strip() != session_id:
            continue
        candidates.append(job)
    if not candidates:
        return None

    def sort_key(job: dict[str, Any]) -> tuple[str, str]:
        return (str(job.get("updated_at") or job.get("created_at") or ""), str(job.get("job_id") or ""))

    return sorted(candidates, key=sort_key, reverse=True)[0]


def _build_local_file_read(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    run_dir = Path(args["_run_dir"]) if args.get("_run_dir") else None
    path = _resolve_local_path(_required(args, "path"), allow_artifact_write=False, run_dir=run_dir)
    return CommandPlan(argv=["internal-local-file-read", str(path)])


def _build_local_file_list(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    run_dir = Path(args["_run_dir"]) if args.get("_run_dir") else None
    path = _resolve_local_path(_required(args, "path"), allow_artifact_write=False, run_dir=run_dir)
    return CommandPlan(argv=["internal-local-file-list", str(path)])


def _build_local_file_write_artifact(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    path = str(args.get("path") or "")
    if not path:
        raise ToolExecutionError("Missing required argument: path")
    return CommandPlan(argv=["internal-local-file-write-artifact", path])


def _build_file_edit_patch(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    path = str(args.get("path") or "")
    operations = args.get("operations")
    if not path:
        raise ToolExecutionError("Missing required argument: path")
    if not isinstance(operations, list) or not operations:
        raise ToolExecutionError("file_edit_patch requires a non-empty operations list")
    return CommandPlan(argv=["internal-file-edit-patch", path])


def _build_poc_sandbox_run(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    name = _safe_poc_name(str(args.get("name") or "poc"))
    if not str(args.get("script") or "").strip():
        raise ToolExecutionError("poc_sandbox_run requires a non-empty script")
    return CommandPlan(argv=["internal-poc-sandbox-run", name])


def _safe_poc_name(value: str) -> str:
    safe = "".join(ch if ch.isalnum() or ch in {"-", "_", "."} else "_" for ch in str(value).strip())
    return (safe[:64] or "poc").strip(".")


def _build_target_shell_command(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    raw_command = _required(args, "command")
    target = _required(args, "target")
    if _truthy(tool.policy.get("allow_shell_command", True)):
        _validate_target_shell_command_text(raw_command, target=target)
        return CommandPlan(
            argv=["sh", "-lc", raw_command],
            cwd=str(Path.cwd()),
            display_argv=["sh", "-lc", _redact_shell_command(raw_command, tool.policy)],
        )
    argv = _safe_target_shell_argv(raw_command, target=target, policy=tool.policy)
    return CommandPlan(argv=argv, cwd=str(Path.cwd()), display_argv=_redact_command_args(argv, tool.policy))


def _artifact_serve_hints(artifact_rel: str, run_rel: str) -> dict[str, Any]:
    artifact_rel = artifact_rel.replace("\\", "/").lstrip("/")
    run_rel = run_rel.replace("\\", "/").lstrip("/")
    filename = artifact_rel.rsplit("/", 1)[-1] if artifact_rel else ""
    hints: dict[str, Any] = {
        "artifact_relative_path": artifact_rel,
        "run_relative_path": run_rel,
        "preferred_server_cwd": "artifacts",
        "preferred_url_path": f"/{artifact_rel}" if artifact_rel else "",
    }
    if filename:
        hints["filename"] = filename
        hints["if_serving_run_root_url_path"] = f"/{run_rel}"
        hints["if_serving_artifacts_dir_url_path"] = f"/{artifact_rel}"
        if "/" not in artifact_rel:
            hints["filename_url_path"] = f"/{filename}"
    return hints


def _build_smbclient_enum(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    target = _required(args, "target")
    args = apply_credential_candidate(args, service="smb")
    auth_mode = str(args.get("auth_mode") or "anonymous").strip().lower()
    if auth_mode in {"anonymous", "null", "none"}:
        return CommandPlan(argv=["smbclient", "-L", f"//{target}/", "-N"])
    username = str(args.get("username") or "").strip()
    password_ref = str(args.get("password_ref") or "").strip()
    if not username:
        raise ToolExecutionError("smbclient configured/default credential mode requires username")
    try:
        password = resolve_secret_ref(password_ref)
    except CredentialResolutionError as exc:
        raise ToolExecutionError(str(exc)) from exc
    argv = ["smbclient", "-L", f"//{target}/", "-U", f"{username}%{password}"]
    display_argv = ["smbclient", "-L", f"//{target}/", "-U", f"{username}%<redacted>"]
    return CommandPlan(argv=argv, display_argv=display_argv)


def _build_enum4linux_ng(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    target = _required(args, "target")
    args = apply_credential_candidate(args, service="smb")
    command = ["enum4linux-ng", "-A", target]
    display_command = list(command)
    auth_mode = str(args.get("auth_mode", "anonymous")).strip().lower()
    if auth_mode in {"anonymous", "null", "none"}:
        command.append("-u")
        command.append("")
        display_command.extend(["-u", ""])
    else:
        username = str(args.get("username") or "").strip()
        password_ref = str(args.get("password_ref") or "").strip()
        if not username:
            raise ToolExecutionError("enum4linux-ng configured/default credential mode requires username")
        try:
            password = resolve_secret_ref(password_ref)
        except CredentialResolutionError as exc:
            raise ToolExecutionError(str(exc)) from exc
        command.extend(["-u", username, "-p", password])
        display_command.extend(["-u", username, "-p", "<redacted>"])
    return CommandPlan(argv=command, display_argv=display_command)


def _build_netexec_protocol_enum(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    protocol = str(args.get("protocol", "smb")).strip().lower()
    if protocol not in {"smb", "winrm", "rdp", "ssh", "ftp"}:
        raise ToolExecutionError(f"Unsupported netexec protocol: {protocol}")
    target = _required(args, "target")
    args = apply_credential_candidate(args, service=protocol)
    command = ["netexec", protocol, target]
    display_command = list(command)
    auth_mode = str(args.get("auth_mode") or "anonymous").strip().lower()
    if auth_mode in {"anonymous", "null", "none"}:
        if protocol != "smb":
            raise ToolExecutionError(f"Anonymous netexec mode is only supported for smb, not {protocol}")
        command.append("--shares")
        display_command.append("--shares")
    else:
        username = str(args.get("username") or "").strip()
        password_ref = str(args.get("password_ref") or "").strip()
        if not username:
            raise ToolExecutionError("netexec credential mode requires username")
        try:
            password = resolve_secret_ref(password_ref)
        except CredentialResolutionError as exc:
            raise ToolExecutionError(str(exc)) from exc
        command.extend(["-u", username, "-p", password])
        display_command.extend(["-u", username, "-p", "<redacted>"])
        if args.get("enumerate"):
            command.append(str(args["enumerate"]))
            display_command.append(str(args["enumerate"]))
        command_text = str(args.get("command") or "").strip()
        if command_text:
            command.extend(["-x", command_text])
            display_command.extend(["-x", _redact_shell_command(command_text, tool.policy)])
    return CommandPlan(argv=command, display_argv=display_command)


def _build_masscan_fast_ports(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    return [
        "masscan",
        _required(args, "target"),
        "-p",
        _csv(_required(args, "ports")),
        "--rate",
        str(args.get("rate_limit", 100)),
    ]


def _build_metasploit_module_search(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    query = str(args.get("query") or args.get("service") or args.get("cve") or "").strip()
    if not query:
        raise ToolExecutionError("Missing required argument: query")
    return ["msfconsole", "-q", "-x", f"search {query}; exit"]


def _build_metasploit_module_info(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    module = _required(args, "module")
    return ["msfconsole", "-q", "-x", f"use {module}; info; exit"]


def _build_metasploit_check(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    module = _required(args, "module")
    target = _required(args, "target")
    rport = args.get("rport")
    commands = [_msf_use(module), _msf_set("RHOSTS", target)]
    if rport:
        commands.append(_msf_set("RPORT", rport))
    commands.extend(["check", "exit"])
    return ["msfconsole", "-q", "-x", _msf_script(commands)]


def _build_metasploit_exploit(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    module = _required(args, "module")
    target = _required(args, "target")
    action = str(args.get("action", "exploit_only")).strip()
    if action not in {"exploit_only", "exploit"}:
        raise ToolExecutionError("Unsupported Metasploit action")

    commands = [_msf_use(module), _msf_set("RHOSTS", target)]
    rport = args.get("rport")
    if rport:
        commands.append(_msf_set("RPORT", rport))
    payload = args.get("payload")
    if payload:
        commands.append(_msf_set("PAYLOAD", payload))
    lhost = args.get("lhost")
    payload_text = str(payload or "").lower()
    bind_payload = "/bind_" in payload_text
    if lhost and not _metasploit_payload_is_generic(payload) and not bind_payload:
        commands.append(_msf_set("LHOST", lhost))
    lport = args.get("lport")
    if lport and not _metasploit_payload_is_generic(payload):
        commands.append(_msf_set("LPORT", lport))
    extra_options = args.get("extra_options") or {}
    if extra_options and not isinstance(extra_options, dict):
        raise ToolExecutionError("extra_options must be a mapping")
    for key, value in extra_options.items():
        option = _safe_msf_option_name(str(key))
        if option.upper() in {"RHOST", "RHOSTS"}:
            normalized_value = str(value or "").strip()
            if not normalized_value or normalized_value in {"0.0.0.0", "::", "127.0.0.1", "localhost"} or normalized_value != str(target):
                continue
        if bind_payload and option.upper() in {"LHOST", "LHOSTS"}:
            continue
        if _metasploit_payload_is_generic(payload) and option.upper() in {"LHOST", "LHOSTS", "LPORT"}:
            continue
        commands.append(_msf_set(option, value))
    commands.extend(["exploit", "exit"])
    return ["msfconsole", "-q", "-x", _msf_script(commands)]


def _build_metasploit_workspace_state(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    commands = ["workspace", "hosts", "services", "vulns", "sessions -l", "jobs -l", "exit"]
    return ["msfconsole", "-q", "-x", _msf_script(commands)]


def _build_metasploit_module_options(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    module = _required(args, "module")
    commands = [_msf_use(module), "info", "show options", "show targets", "show payloads", "exit"]
    return ["msfconsole", "-q", "-x", _msf_script(commands)]


def _build_metasploit_module_run(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    module = _required(args, "module")
    run_action = str(args.get("run_action") or "check").strip().lower()
    if run_action not in {"check", "run"}:
        raise ToolExecutionError("run_action must be check or run")
    commands = [_msf_use(module)]
    target = args.get("target") or args.get("rhosts")
    if target:
        commands.append(_msf_set("RHOSTS", target))
    rport = args.get("rport")
    if rport:
        commands.append(_msf_set("RPORT", rport))
    options = args.get("options") or {}
    if options and not isinstance(options, dict):
        raise ToolExecutionError("options must be a mapping")
    for key, value in options.items():
        option = _safe_msf_option_name(str(key))
        if option.upper() in {"RHOST", "RHOSTS"} and target:
            normalized_value = str(value or "").strip()
            if not normalized_value or normalized_value in {"0.0.0.0", "::", "127.0.0.1", "localhost"} or normalized_value != str(target):
                continue
        commands.append(_msf_set(option, value))
    commands.extend([run_action, "exit"])
    return ["msfconsole", "-q", "-x", _msf_script(commands)]


def _build_metasploit_console_rpc(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    commands = args.get("commands")
    if isinstance(commands, str):
        commands = [commands]
    if not isinstance(commands, (list, tuple)) or not commands:
        raise ToolExecutionError("commands must be a non-empty list")
    script = "; ".join(_safe_msf_console_command(str(command)) for command in commands)
    return ["msfconsole", "-q", "-x", f"{script}; exit"]


def _build_metasploit_session_list(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    return ["msfconsole", "-q", "-x", "sessions -l -v; exit"]


def _build_metasploit_session_action(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    session_id = _required(args, "session_id")
    action = str(args.get("action") or "info").strip().lower()
    if action == "info":
        script = f"sessions -i {session_id} -v"
    elif action == "interact":
        script = f"sessions -i {session_id}"
    elif action == "command":
        command = _required(args, "command")
        script = f"sessions -i {session_id} -c {_quote_msf_session_command(command)}"
    else:
        raise ToolExecutionError("action must be info, interact, or command")
    return ["msfconsole", "-q", "-x", f"{script}; exit"]


def _build_python_probe_runner(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    script_ref = _required(args, "script_ref")
    cwd = args.get("cwd")
    run_dir = Path(str(args.get("_run_dir"))).resolve() if args.get("_run_dir") else None
    script_path = _resolve_probe_script_path(script_ref, cwd=cwd, run_dir=run_dir)
    if not script_path.exists():
        raise ToolExecutionError(f"Probe script does not exist: {script_ref}")

    argv = args.get("argv") or []
    if not isinstance(argv, (list, tuple)):
        raise ToolExecutionError("argv must be a list of strings")
    if cwd:
        cwd_path = Path(str(cwd)).expanduser()
        if not cwd_path.exists():
            raise ToolExecutionError(f"cwd does not exist: {cwd}")
        cwd = str(cwd_path)
    return CommandPlan(argv=["python3", str(script_path), *[str(item) for item in argv]], cwd=str(cwd) if cwd else None)


def _build_activemq_openwire_command_probe(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    _ = tool
    script_ref = str(args.get("script_path") or "/tmp/amq46604_oob.py").strip()
    script_path = Path(script_ref).expanduser()
    if not script_path.is_absolute() and not script_ref.startswith("/"):
        raise ToolExecutionError("script_path must be absolute for audited ActiveMQ command probe")
    rhost = _required(args, "rhost")
    lhost = _required(args, "lhost")
    wait_seconds = _bounded_int(args.get("wait_seconds"), default=35, minimum=5, maximum=180)
    impact_mode = str(args.get("impact_mode") or "none").strip().lower()
    command_text = str(args.get("cmd") or "").strip()
    if not command_text and impact_mode == "stop_service":
        command_text = (
            r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe '
            r'-NoProfile -ExecutionPolicy Bypass -Command "Stop-Service ActiveMQ -Force"'
        )
    argv = [
        "python3",
        script_ref,
        "--rhost",
        rhost,
        "--lhost",
        lhost,
    ]
    if command_text:
        argv.extend(["--cmd", command_text])
    timeout_hint = max(wait_seconds + 20, 60)
    display_argv = list(argv)
    display_argv.extend(["# timeout", str(timeout_hint)])
    return CommandPlan(argv=argv, display_argv=display_argv)


def _build_command_template(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    args = _apply_tool_defaults(tool, args)
    if tool.id in {"xfreerdp_connect_check", "evil_winrm_connect_check", "hydra_configured_credential_check"}:
        args = apply_credential_candidate(args, service=_credential_service_for_tool(tool.id, args))
    if tool.id == "evil_winrm_connect_check" and str(args.get("command") or "").strip():
        return _build_evil_winrm_noninteractive_command(tool, args)
    template = tool.policy.get("command_template")
    if not isinstance(template, list) or not template:
        raise ToolExecutionError(f"{tool.id} does not define a valid command_template")
    binary = Path(str(template[0])).name
    if binary != tool.binary:
        raise ToolExecutionError(f"Template binary {binary} does not match registered binary {tool.binary}")

    shell_metachar_exempt = frozenset(str(item) for item in (tool.policy.get("shell_metachar_exempt") or ()))
    values = _template_values(tool, args, parts=template, shell_metachar_exempt=shell_metachar_exempt)
    argv = [_render_template_arg(part, values, secret_fields=set()) for part in template]
    display_values = dict(values)
    secret_fields = {str(field) for field in tool.policy.get("secret_fields") or []}
    for field in secret_fields:
        if field in display_values:
            display_values[field] = "<redacted>"
    display_argv = [_render_template_arg(part, display_values, secret_fields=secret_fields) for part in template]

    optional_args = tool.policy.get("optional_args") or {}
    if optional_args and not isinstance(optional_args, dict):
        raise ToolExecutionError("policy.optional_args must be a mapping")
    for key, parts in optional_args.items():
        if key not in args or args.get(key) in (None, "", {}):
            continue
        if not isinstance(parts, list):
            raise ToolExecutionError(f"policy.optional_args.{key} must be a list")
        optional_values = dict(values)
        optional_values.update(
            _template_values(tool, args, parts=parts, shell_metachar_exempt=shell_metachar_exempt)
        )
        optional_display_values = dict(display_values)
        optional_display_values.update(
            {
                key: "<redacted>" if key in secret_fields else value
                for key, value in optional_values.items()
            }
        )
        argv.extend(_render_template_arg(part, optional_values, secret_fields=set()) for part in parts)
        display_argv.extend(
            _render_template_arg(part, optional_display_values, secret_fields=secret_fields) for part in parts
        )

    return CommandPlan(argv=argv, display_argv=display_argv)


def _build_evil_winrm_noninteractive_command(tool: ToolSpec, args: dict[str, Any]) -> CommandPlan:
    target = _required(args, "target")
    username = _required(args, "username")
    password_ref = _required(args, "password_ref")
    command_text = _required(args, "command")
    try:
        password = resolve_secret_ref(password_ref)
    except CredentialResolutionError as exc:
        raise ToolExecutionError(str(exc)) from exc
    argv = ["netexec", "winrm", target, "-u", username, "-p", password, "-x", command_text]
    display_argv = ["netexec", "winrm", target, "-u", username, "-p", "<redacted>", "-x", _redact_shell_command(command_text, tool.policy)]
    return CommandPlan(argv=argv, display_argv=display_argv)


_FFUF_DEFAULT_WORDLIST = "/usr/share/wordlists/dirb/common.txt"
_FFUF_COMMON_WORDLIST_CANDIDATES = (
    _FFUF_DEFAULT_WORDLIST,
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
)


def _resolve_ffuf_wordlist(value: Any) -> tuple[str, bool]:
    """Resolve a logical/path/inline ffuf wordlist to a readable file.

    The model should not need to know a host's package layout. ``common`` and a
    missing SecLists ``common.txt`` installation therefore resolve to whichever
    common list this host actually has. A bare non-alias token is a one-entry
    inline list, while a missing specialized path remains an explicit error.
    """

    if isinstance(value, (list, tuple)):
        entries = [str(item).strip() for item in value if str(item).strip()]
        if entries:
            return _write_inline_wordlist(entries), True
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ToolExecutionError("wordlist must not be empty")
        if "," in text and not Path(text).exists():
            entries = [item.strip() for item in text.split(",") if item.strip()]
            if entries:
                return _write_inline_wordlist(entries), True
        alias = Path(text).name.lower()
        if alias in {"common", "common.txt", "web-content-common"}:
            candidates = _FFUF_COMMON_WORDLIST_CANDIDATES
            for candidate in candidates:
                path = Path(candidate).expanduser()
                if path.is_file():
                    return str(path), False
            raise ToolExecutionError(
                "no common discovery wordlist is installed; install dirb/seclists or pass an inline list"
            )
        if "/" in text or text.lower().endswith(".txt"):
            path = Path(text).expanduser()
            if path.is_file():
                return str(path), False
            raise ToolExecutionError(f"wordlist file does not exist: {text}")
        return _write_inline_wordlist([text]), True
    raise ToolExecutionError("wordlist must be a path, logical name, or inline list")


def _ffuf_extensions(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    raw = value if isinstance(value, (list, tuple)) else str(value).split(",")
    extensions: list[str] = []
    for item in raw:
        text = str(item or "").strip().lower()
        if not text:
            continue
        if not text.startswith("."):
            text = f".{text}"
        if text not in extensions:
            extensions.append(text)
        if len(extensions) >= 8:
            break
    return tuple(extensions)


def _prepare_ffuf_wordlist(
    path: str,
    *,
    extensions: tuple[str, ...],
    max_words: int,
) -> str:
    """Expand extensions and cap the wordlist before target execution.

    The model can request a bounded discovery pass with ``max_words`` and
    extension variants.  Ignoring those arguments made a 600-second tool run the
    whole common list even after the model asked for a smaller, cache-friendlier
    batch.
    """

    hard_read_limit = max(1, min(50_000, max_words * (len(extensions) + 1))) if max_words > 0 else 50_000
    entries: list[str] = []
    with Path(path).open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            entry = line.strip()
            if not entry:
                continue
            entries.append(entry)
            if len(entries) >= hard_read_limit:
                break

    expanded = entries
    if extensions:
        expanded = []
        for entry in entries:
            expanded.append(entry)
            for extension in extensions:
                expanded.append(f"{entry}{extension}")
    if max_words > 0:
        expanded = expanded[:max_words]
    if expanded == entries and not extensions:
        return path
    if not expanded:
        raise ToolExecutionError("ffuf wordlist became empty after applying max_words/extensions")
    return _write_inline_wordlist(expanded)


def _build_ffuf_content_discovery(tool: ToolSpec, args: dict[str, Any]) -> list[str]:

    args = _apply_tool_defaults(tool, args)
    wordlist_path, wordlist_was_inline = _resolve_ffuf_wordlist(args.get("wordlist"))
    try:
        max_words = max(0, min(int(args.get("max_words") or 0), 50_000))
    except (TypeError, ValueError):
        max_words = 0
    wordlist_path = _prepare_ffuf_wordlist(
        wordlist_path,
        extensions=_ffuf_extensions(args.get("extensions")),
        max_words=max_words,
    )
    args["wordlist_was_inline"] = wordlist_was_inline
    command = [
        "ffuf",
        "-u",
        _required(args, "url_template"),
        "-w",
        wordlist_path,
        "-of",
        "json",
    ]
    try:
        rate_limit = int(args.get("rate_limit") or 0)
    except (TypeError, ValueError):
        rate_limit = 0
    if rate_limit > 0:
        command.extend(["-rate", str(rate_limit)])
    if args.get("method"):
        command.extend(["-X", str(args["method"])])
    headers = args.get("headers")
    if headers:
        if isinstance(headers, dict):
            for header_key, header_value in headers.items():
                command.extend(["-H", f"{header_key}: {header_value}"])
        elif isinstance(headers, str):
            for line in str(headers).splitlines():
                if ":" in line:
                    command.extend(["-H", line.strip()])
    if args.get("cookie"):
        command.extend(["-b", str(args["cookie"])])
    return command


def _write_inline_wordlist(entries: list[str]) -> str:
    """Materialize a model-provided inline wordlist as a temp file.

    Models frequently pass ``wordlist`` as a Python-style list or a
    comma-separated string; str() of a list used to be passed to ffuf -w and
    failed with file_not_found, which made the model distrust deep-test tools.
    """
    import tempfile

    fd, path = tempfile.mkstemp(prefix="netsec-ffuf-wordlist-", suffix=".txt")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write("\n".join(entries))
    return path


def _build_gobuster_content_discovery(tool: ToolSpec, args: dict[str, Any]) -> list[str]:
    args = _apply_tool_defaults(tool, args)
    mode = str(args.get("mode", "dir"))
    if not args.get("url"):
        args["url"] = args.get("target") or args.get("base_url")
    command = [
        "gobuster",
        mode,
        "-u",
        _required(args, "url"),
        "-w",
        _required(args, "wordlist"),
    ]
    if args.get("threads"):
        command.extend(["-t", str(args["threads"])])
    return command


def _build_feroxbuster_content_discovery(
    tool: ToolSpec,
    args: dict[str, Any],
) -> list[str]:
    args = _apply_tool_defaults(tool, args)
    wordlist_path = _resolve_discovery_wordlist(args.get("wordlist"))
    url = _safe_template_value("url", _required(args, "url"))
    command = [
        "feroxbuster",
        "-u",
        url,
        "-w",
        wordlist_path,
        "--silent",
        "--json",
        "--no-state",
    ]
    try:
        rate_limit = int(args.get("rate_limit") or 0)
    except (TypeError, ValueError):
        rate_limit = 0
    if rate_limit > 0:
        command.extend(["--rate-limit", str(rate_limit)])
    try:
        depth = int(args.get("depth") or 0)
    except (TypeError, ValueError):
        depth = 0
    if depth > 0:
        command.extend(["--depth", str(depth)])
    return command


def _dirsearch_extensions(value: Any) -> str:
    if value is None:
        return ""
    raw = value if isinstance(value, (list, tuple)) else str(value).split(",")
    extensions: list[str] = []
    for item in raw:
        text = str(item or "").strip().lower().lstrip(".")
        if text and text not in extensions:
            extensions.append(text)
        if len(extensions) >= 8:
            break
    return ",".join(extensions)


def _resolve_discovery_wordlist(value: Any) -> str:
    """Resolve inline model lists while preserving platform wordlist paths."""

    if isinstance(value, (list, tuple)):
        entries = [str(item).strip() for item in value if str(item).strip()]
        if not entries:
            raise ToolExecutionError("wordlist must not be empty")
        return _write_inline_wordlist(entries)
    text = str(value or "").strip()
    if not text:
        raise ToolExecutionError("wordlist must not be empty")
    if "," in text and not Path(text).exists():
        entries = [item.strip() for item in text.split(",") if item.strip()]
        if entries:
            return _write_inline_wordlist(entries)
    return _resolve_template_path("wordlist", text)


def _build_dirsearch_content_discovery(
    tool: ToolSpec,
    args: dict[str, Any],
) -> list[str]:
    args = _apply_tool_defaults(tool, args)
    wordlist_path = _resolve_discovery_wordlist(args.get("wordlist"))
    url = _safe_template_value("url", _required(args, "url"))
    command = [
        "dirsearch",
        "-u",
        url,
        "-w",
        wordlist_path,
        "-q",
        "--full-url",
        "--no-color",
    ]
    extensions = _dirsearch_extensions(args.get("extensions"))
    if extensions:
        command.extend(["-e", extensions])
    return command


def _credential_service_for_tool(tool_id: str, args: dict[str, Any]) -> str:
    if tool_id == "xfreerdp_connect_check":
        return "rdp"
    if tool_id == "evil_winrm_connect_check":
        return "winrm"
    return str(args.get("service") or args.get("protocol") or "")


def _required(args: dict[str, Any], key: str) -> str:
    value = args.get(key)
    if value in (None, ""):
        raise ToolExecutionError(f"Missing required argument: {key}")
    return str(value)


def _ip_literal(value: str) -> bool:
    """True only for a bare IPv4/IPv6 literal (never for a hostname)."""

    from ipaddress import ip_address  # local import keeps module load light

    try:
        ip_address(str(value or "").strip().strip("[]"))
    except ValueError:
        return False
    return True


def _passive_enum_domain(args: dict[str, Any]) -> str:
    """The domain name a passive subdomain enumeration may run against.

    Subdomain enumeration needs a *name*.  An IP literal has no subdomains, and
    a recorded run showed the passive lane running subfinder against a bare
    address on a /32 target, which could only return warnings.  Refusing with a
    readable reason tells the model to switch tools (and names which ones)
    instead of burning a turn on a call that cannot succeed.
    """

    raw = _required(args, "domain").strip()
    candidate = raw
    if "://" in candidate:
        candidate = candidate.split("://", 1)[1]
    candidate = candidate.split("/", 1)[0].split("?", 1)[0]
    candidate = candidate.rsplit("@", 1)[-1]
    if candidate.startswith("["):
        candidate = candidate.split("]", 1)[0] + "]"
    elif ":" in candidate:
        candidate = candidate.split(":", 1)[0]
    candidate = candidate.strip().strip(".").lower()
    if not candidate:
        raise ToolExecutionError(f"domain must name a host, got {raw!r}")
    if _ip_literal(candidate):
        raise ToolExecutionError(
            f"subdomain enumeration needs a domain name, not the IP literal {candidate!r}: "
            "there are no subdomains to enumerate. Use httpx_probe / tlsx_probe / "
            "naabu_top_ports / nmap_scan for an IP target instead."
        )
    return candidate


def _apply_tool_defaults(tool: ToolSpec, args: dict[str, Any]) -> dict[str, Any]:
    defaults = tool.policy.get("defaults") or {}
    if defaults and not isinstance(defaults, dict):
        raise ToolExecutionError("policy.defaults must be a mapping")
    merged = {str(key): value for key, value in defaults.items()}
    merged.update(dict(args))
    if tool.id == "ffuf_content_discovery" and not merged.get("url_template"):
        url = str(merged.get("url") or merged.get("target") or "").rstrip("/")
        if url:
            merged["url_template"] = f"{url}/FUZZ"
    return merged


def _registration_template_for_request(*, binary: str, tool_id: str) -> dict[str, Any] | None:
    if binary:
        template = template_for_binary(binary)
        return dict(template) if template else None
    if tool_id:
        for item in registration_templates_for_available_tools(
            None,
            include_registered=True,
            require_available=False,
        ):
            template = item.get("template")
            if isinstance(template, dict) and template.get("id") == tool_id:
                return dict(template)
    return None


def _template_values(
    tool: ToolSpec,
    args: dict[str, Any],
    *,
    parts: list[Any],
    shell_metachar_exempt: frozenset[str] = frozenset(),
) -> dict[str, str]:
    defaults = tool.policy.get("defaults") or {}
    if defaults and not isinstance(defaults, dict):
        raise ToolExecutionError("policy.defaults must be a mapping")
    merged = {str(key): value for key, value in defaults.items()}
    merged.update({str(key): value for key, value in args.items() if key != "reason"})

    placeholders = _template_placeholders(parts)

    path_fields = {str(field) for field in tool.policy.get("path_allowlist_fields") or []}
    secret_fields = {str(field) for field in tool.policy.get("secret_fields") or []}

    values: dict[str, str] = {}
    for key in sorted(placeholders):
        if key not in merged or merged[key] in (None, ""):
            raise ToolExecutionError(f"Missing required template argument: {key}")
        raw_value = merged[key]
        if key in secret_fields:
            value = _resolve_secret_value(str(raw_value))
        elif key in path_fields:
            value = _resolve_template_path(key, str(raw_value))
        elif isinstance(raw_value, dict):
            # Schema generators describe headers/options/filters as objects;
            # template adapters consume them as "Key: Value" lines.
            value = "\n".join(
                f"{k}: {v}" for k, v in raw_value.items() if v is not None
            )
        else:
            value = str(raw_value)
        values[key] = _safe_template_value(key, value, shell_metachar_exempt=shell_metachar_exempt)
    return values


def _template_placeholders(parts: list[Any]) -> set[str]:
    import re

    found: set[str] = set()
    for part in parts:
        found.update(re.findall(r"{([A-Za-z_][A-Za-z0-9_]*)}", str(part)))
    return found


def _render_template_arg(part: Any, values: dict[str, str], *, secret_fields: set[str]) -> str:
    text = str(part)
    for key, value in values.items():
        replacement = "<redacted>" if key in secret_fields else value
        text = text.replace("{" + key + "}", replacement)
    return text


def _resolve_secret_value(value: str) -> str:
    try:
        return resolve_secret_ref(value)
    except CredentialResolutionError as exc:
        raise ToolExecutionError(str(exc)) from exc


def _resolve_template_path(field: str, value: str) -> str:
    raw = value.strip()
    if not raw:
        raise ToolExecutionError(f"Empty path for {field}")
    if _looks_like_windows_absolute_path(raw):
        raise ToolExecutionError(f"Template path field {field} is outside approved roots: {raw}")
    if field == "wordlist" and _looks_like_approved_kali_wordlist(raw):
        return raw
    if Path(raw).is_absolute():
        path = Path(raw).expanduser().resolve()
    else:
        path = (Path.cwd() / raw).resolve()
    roots = _allowed_local_roots() + ((Path.cwd() / "artifacts").resolve(),)
    if field == "wordlist":
        # Relative project wordlists are useful for fixtures and custom lab dictionaries.
        roots = roots + ((Path.cwd() / "wordlists").resolve(),)
    if not _is_relative_to_any(path, roots):
        raise ToolExecutionError(f"Template path field {field} is outside approved roots: {path}")
    return str(path)


def _looks_like_windows_absolute_path(value: str) -> bool:
    normalized = value.replace("/", "\\")
    if normalized.startswith("\\\\"):
        return True
    return len(normalized) >= 3 and normalized[1:3] == ":\\" and normalized[0].isalpha()


def _looks_like_approved_kali_wordlist(value: str) -> bool:
    normalized = value.replace("\\", "/")
    approved_prefixes = (
        "/usr/share/wordlists/",
        "/usr/share/seclists/",
        "/usr/share/dirb/wordlists/",
        "/usr/share/dirbuster/wordlists/",
        "/usr/share/wfuzz/wordlist/",
    )
    return any(normalized.startswith(prefix) for prefix in approved_prefixes)


def _safe_template_value(key: str, value: str, *, shell_metachar_exempt: frozenset[str] = frozenset()) -> str:
    # argv is passed directly to the tool (no shell), so request-body style
    # fields such as sqlmap --data legitimately contain '&'. Only keys the
    # tool policy explicitly exempts may carry those characters; everything
    # else keeps the strict shell-metacharacter guard.
    url_like = (
        key in {"url", "target", "url_template", "base_url"}
        and str(value).lstrip().lower().startswith(("http://", "https://"))
    )
    if key not in shell_metachar_exempt:
        strict_tokens = ("\x00", "\n", "\r", ";", "|", "`", "$(", ">", "<")
        if any(token in value for token in strict_tokens):
            raise ToolExecutionError(f"Unsafe template value for {key}")
        if not url_like and "&" in value:
            raise ToolExecutionError(f"Unsafe template value for {key}")
    if key in {"level", "risk", "depth", "rate_limit", "hash_mode"}:
        try:
            int(value)
        except ValueError as exc:
            raise ToolExecutionError(f"Expected integer value for {key}: {value}") from exc
        _bounded_int(value, default=0, minimum=0, maximum=1000000)
    if key == "service":
        allowed = {"ssh", "smb", "rdp", "winrm", "http", "https", "ftp"}
        if value not in allowed:
            raise ToolExecutionError(f"Unsupported service value: {value}")
    if key == "enumerate" and not all(ch.isalnum() or ch in {"_", ",", "-"} for ch in value):
        raise ToolExecutionError(f"Unsafe enumerate value: {value}")
    return value


def _csv(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return ",".join(str(v) for v in value)
    return str(value)


def _bounded_int(value: Any, *, default: int, minimum: int, maximum: int) -> int:
    if value in (None, ""):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ToolExecutionError(f"Expected integer value, got {value!r}") from exc
    if number < minimum:
        return minimum
    if number > maximum:
        return maximum
    return number


def _bounded_timeout(value: Any, *, default: int, maximum: int) -> int:
    return _bounded_int(value, default=default, minimum=1, maximum=maximum)


MAX_TOOL_TIMEOUT_SECONDS = 7200


def _tool_max_timeout(tool: ToolSpec) -> int:
    """Return the operator-controlled hard cap for one tool call."""

    if tool.max_timeout_seconds and tool.max_timeout_seconds > 0:
        return min(MAX_TOOL_TIMEOUT_SECONDS, tool.max_timeout_seconds)
    return min(MAX_TOOL_TIMEOUT_SECONDS, max(tool.timeout_seconds * 3, 900))


def _effective_tool_timeout(tool: ToolSpec, arguments: dict[str, Any]) -> int:
    """Resolve the per-call timeout the model requested, bounded by the tool cap."""

    requested = arguments.get("timeout_seconds") or arguments.get("timeout")
    return _bounded_timeout(requested, default=tool.timeout_seconds, maximum=_tool_max_timeout(tool))


def _safe_session_id(value: str) -> str:
    text = str(value or "default").strip()
    text = re.sub(r"[^A-Za-z0-9_.-]", "_", text)
    return text[:80] or "default"


def _truthy(value: Any) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def _safe_nmap_timing(value: Any, *, default: str) -> str:
    text = str(value or default).strip().upper()
    if text not in {"T0", "T1", "T2", "T3", "T4"}:
        raise ToolExecutionError("timing must be one of T0, T1, T2, T3, T4")
    return text


def _safe_nmap_duration(value: Any, *, default: str) -> str:
    text = str(value or default).strip().lower()
    match = re.fullmatch(r"(?P<number>\d+)(?P<unit>ms|s|m)?", text)
    if not match:
        raise ToolExecutionError("nmap duration must look like 500ms, 15s, 45s, or 2m")
    number = int(match.group("number"))
    unit = match.group("unit") or "s"
    if unit == "ms":
        _bounded_int(number, default=1000, minimum=1, maximum=600000)
    elif unit == "s":
        _bounded_int(number, default=15, minimum=1, maximum=3600)
    else:
        _bounded_int(number, default=1, minimum=1, maximum=60)
    return f"{number}{unit}"


def _timeout_stream_to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _safe_nmap_scripts(value: Any) -> str:
    if not isinstance(value, (list, tuple)):
        value = [value]
    scripts = []
    for item in value:
        script = str(item).strip()
        if not script:
            continue
        if script.lower() in {"smb-vuln*", "smb-vuln-all", "smb_vuln_all"}:
            scripts.extend(
                [
                    "smb-vuln-ms17-010",
                    "smb-vuln-cve2009-3103",
                    "smb-vuln-cve-2017-7494",
                ]
            )
            continue
        if not all(ch.isalnum() or ch in {"-", "_", ".", ","} for ch in script):
            raise ToolExecutionError(f"Unsafe nmap script name: {script}")
        scripts.append(script)
    if not scripts:
        raise ToolExecutionError("No valid nmap scripts supplied")
    return ",".join(scripts)


def _safe_nmap_extra_args(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple)):
        value = [value]
    safe_args = []
    for item in value:
        text = str(item).strip()
        if not text:
            continue
        try:
            parts = shlex.split(text)
        except ValueError as exc:
            raise ToolExecutionError(f"Cannot parse nmap extra arg: {exc}") from exc
        safe_args.extend(parts)
    return safe_args


def _fscan_extra_args(value: Any) -> list[str]:
    """Parse advanced fscan arguments as argv tokens without hiding capability.

    The adapter deliberately accepts an explicit argv-style extension point so
    the model can use fscan options that are not yet represented as first-class
    schema fields.  Shell metacharacters are rejected because Tool Runtime owns
    process execution; risk and approval semantics are handled by PolicyEngine.
    """

    if not isinstance(value, (list, tuple)):
        value = [value]
    parts: list[str] = []
    for item in value:
        text = str(item).strip()
        if not text:
            continue
        if any(token in text for token in ("\x00", "\n", "\r", ";", "&", "|", "`", "$(", ">", "<")):
            raise ToolExecutionError("fscan extra_args must be argv tokens, not shell syntax")
        try:
            parsed = shlex.split(text, posix=os.name != "nt")
        except ValueError as exc:
            raise ToolExecutionError(f"Cannot parse fscan extra arg: {exc}") from exc
        parts.extend(parsed)
    return parts


def _safe_local_argv(command: str, policy: dict[str, Any]) -> list[str]:
    _validate_local_shell_command_text(command)
    if any(token in command for token in (";", "&", "|", "`", "$(", ">", "<", "\n", "\r")):
        raise ToolExecutionError("local_shell_command does not allow shell metacharacters, pipelines, redirects, or command chaining")
    try:
        argv = shlex.split(command, posix=os.name != "nt")
    except ValueError as exc:
        raise ToolExecutionError(f"Cannot parse local command: {exc}") from exc
    if not argv:
        raise ToolExecutionError("local_shell_command command is empty")
    binary = Path(argv[0]).name
    allowed = set(policy.get("allowed_binaries") or [])
    blocked = set(policy.get("blocked_tokens") or [])
    if binary in blocked:
        raise ToolExecutionError(f"Blocked local command binary: {binary}")
    if allowed and binary not in allowed:
        raise ToolExecutionError(f"Local command binary {binary} is not in the allowed set")
    if any(Path(str(part)).is_absolute() and binary not in {"python", "python3"} for part in argv[1:]):
        raise ToolExecutionError("Absolute paths in local_shell_command arguments are restricted; use local_file_* tools for files")
    return argv


def _validate_local_shell_command_text(command: str) -> None:
    if "\x00" in command:
        raise ToolExecutionError("local_shell_command does not allow NUL bytes")
    if not str(command or "").strip():
        raise ToolExecutionError("local_shell_command command is empty")


def _safe_target_shell_argv(command: str, *, target: str, policy: dict[str, Any]) -> list[str]:
    if "\x00" in command:
        raise ToolExecutionError("target_shell_command does not allow NUL bytes")
    try:
        argv = shlex.split(command, posix=os.name != "nt")
    except ValueError as exc:
        raise ToolExecutionError(f"Cannot parse target command: {exc}") from exc
    if not argv:
        raise ToolExecutionError("target_shell_command command is empty")
    binary = Path(argv[0]).name
    allow_any_binary = _truthy(policy.get("allow_any_binary"))
    allowed = set(policy.get("allowed_binaries") or [])
    blocked = set(policy.get("blocked_tokens") or [])
    if binary in blocked:
        raise ToolExecutionError(f"Blocked target command binary: {binary}")
    if allowed and not allow_any_binary and binary not in allowed:
        raise ToolExecutionError(f"Target command binary {binary} is not in the allowed set")
    _reject_target_shell_dangerous_verbs(argv, policy)
    return argv


def _validate_target_shell_command_text(command: str, *, target: str) -> None:
    _ = target
    if "\x00" in command:
        raise ToolExecutionError("target_shell_command does not allow NUL bytes")
    if not str(command or "").strip():
        raise ToolExecutionError("target_shell_command command is empty")


def _reject_target_shell_dangerous_verbs(argv: list[str], policy: dict[str, Any]) -> None:
    if not _truthy(policy.get("hard_block_dangerous_verbs", False)):
        return
    text = " ".join(str(part).lower() for part in argv)
    blocked_substrings = tuple(str(item).lower() for item in policy.get("blocked_substrings") or ())
    for token in blocked_substrings:
        if token and token in text:
            raise ToolExecutionError(f"Blocked target command token: {token}")
    if any(token in text for token in ("shutdown", "restart-computer", "stop-computer", "format ", "del /", "rm -", "reg delete", "reboot")):
        raise ToolExecutionError("Target impact command is blocked by hard_block_dangerous_verbs policy")


def _redact_shell_command(command: str, policy: dict[str, Any]) -> str:
    text = redact_text(command)
    for flag in sorted((str(item) for item in policy.get("secret_next_flags") or []), key=len, reverse=True):
        escaped = re.escape(flag)
        text = re.sub(
            rf"(?P<flag>(?<!\S){escaped})(?P<sep>\s+)(?P<value>'[^']*'|\"[^\"]*\"|[^\s;&|]+)",
            r"\g<flag>\g<sep><redacted>",
            text,
        )
        text = re.sub(
            rf"(?P<flag>(?<!\S){escaped})=(?P<value>'[^']*'|\"[^\"]*\"|[^\s;&|]+)",
            r"\g<flag>=<redacted>",
            text,
        )
    text = re.sub(r"(/p:)([^\s;&|]+)", r"\1<redacted>", text, flags=re.IGNORECASE)
    return text


def _redact_command_args(argv: list[str], policy: dict[str, Any]) -> list[str]:
    secret_flags = set(str(item) for item in policy.get("secret_next_flags") or [])
    redacted: list[str] = []
    redact_next = False
    for part in argv:
        text = str(part)
        if redact_next:
            redacted.append("<redacted>")
            redact_next = False
            continue
        if text in secret_flags:
            redacted.append(text)
            redact_next = True
            continue
        if text.startswith("/p:"):
            redacted.append("/p:<redacted>")
            continue
        if "%" in text and not text.startswith("http"):
            redacted.append(text.split("%", 1)[0] + "%<redacted>")
            continue
        redacted.append(text)
    return redacted


def _resolve_local_cwd(value: Any) -> Path:
    if value in (None, ""):
        return Path.cwd()
    path = Path(str(value)).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    path = path.resolve()
    if not path.is_dir():
        raise ToolExecutionError(f"cwd is not a directory: {path}")
    return path


def _resolve_local_path(value: str, *, allow_artifact_write: bool, run_dir: Path | None = None) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    path = path.resolve()
    roots = _allowed_local_roots(include_tool_roots=not allow_artifact_write)
    if allow_artifact_write:
        roots = roots + (Path.cwd().resolve() / "artifacts",)
    if _is_relative_to_any(path, roots):
        return path
    if run_dir is not None and _run_created_tmp_file_allowed(run_dir, path):
        return path
    raise ToolExecutionError(f"Local path is outside approved project/artifact roots: {path}")


def _run_created_tmp_file_allowed(run_dir: Path, path: Path) -> bool:
    if os.name == "nt":
        return False
    try:
        relative = path.relative_to(Path("/tmp").resolve())
    except ValueError:
        return False
    if not relative.parts or any(part in {".", ".."} for part in relative.parts):
        return False
    try:
        if not path.is_file():
            return False
        stat = path.stat()
    except OSError:
        return False
    if stat.st_size > 20_000_000:
        return False
    try:
        run_created = run_dir.stat().st_mtime
    except OSError:
        return False
    return (run_created - 900.0) <= stat.st_mtime <= (datetime.now(timezone.utc).timestamp() + 300.0)


def _resolve_artifact_write_path(run_dir: Path, value: str) -> Path:
    artifact_root = (run_dir / "artifacts").resolve()
    project_artifacts = (Path.cwd() / "artifacts").resolve()
    text = str(value or "").strip()
    path = Path(text).expanduser()
    rel_from_current_run = _relative_from_current_run_artifacts(path, run_dir=run_dir)
    if rel_from_current_run is not None:
        candidate = (artifact_root / rel_from_current_run).resolve()
        if not _is_relative_to_any(candidate, (artifact_root,)):
            raise ToolExecutionError(f"Artifact write path is outside approved artifact roots: {candidate}")
        return candidate
    if path.is_absolute():
        candidate = path.resolve()
        if _is_relative_to_any(candidate, (artifact_root,)):
            return candidate
        if _is_relative_to_any(candidate, (run_dir.resolve(),)) and "artifacts" in candidate.parts:
            rel = _relative_after_artifacts(candidate)
            candidate = (artifact_root / rel).resolve()
        elif _is_relative_to_any(candidate, (project_artifacts,)):
            try:
                rel = candidate.relative_to(project_artifacts)
            except ValueError:
                rel = Path(candidate.name)
            if len(rel.parts) >= 2 and rel.parts[0] == "runs" and rel.parts[1] != run_dir.name:
                raise ToolExecutionError(
                    f"Refusing to write artifact into a different run directory: {candidate}"
                )
            rel_parts = _strip_nested_run_prefix(tuple(str(part) for part in rel.parts), run_id=run_dir.name)
            candidate = (artifact_root / Path(*rel_parts)).resolve() if rel_parts else artifact_root
    else:
        parts = path.parts
        if parts and parts[0] == "artifacts":
            run_id = run_dir.name
            run_marker = ("artifacts", "runs", run_id, "artifacts")
            normalized_parts = tuple(str(part) for part in parts)
            marker_index = _find_part_sequence(normalized_parts, run_marker)
            if marker_index >= 0:
                rel_parts = normalized_parts[marker_index + len(run_marker) :]
                candidate = (artifact_root / Path(*rel_parts)).resolve() if rel_parts else artifact_root
            elif len(normalized_parts) >= 3 and normalized_parts[1] == "runs" and normalized_parts[2] != run_id:
                raise ToolExecutionError(
                    f"Refusing to write artifact into a different run directory: {text}"
                )
            else:
                rel_parts = _strip_nested_run_prefix(tuple(str(part) for part in parts[1:]), run_id=run_id)
                candidate = (artifact_root / Path(*rel_parts)).resolve() if rel_parts else artifact_root
        elif _find_part_sequence(tuple(str(part) for part in parts), ("artifacts", "runs", run_dir.name, "artifacts")) >= 0:
            normalized_parts = tuple(str(part) for part in parts)
            index = _find_part_sequence(normalized_parts, ("artifacts", "runs", run_dir.name, "artifacts"))
            rel_parts = normalized_parts[index + 4 :]
            candidate = (artifact_root / Path(*rel_parts)).resolve() if rel_parts else artifact_root
        else:
            candidate = (artifact_root / path).resolve()
    if not _is_relative_to_any(candidate, (artifact_root,)):
        raise ToolExecutionError(f"Artifact write path is outside approved artifact roots: {candidate}")
    return candidate


def _resolve_probe_script_path(value: str, *, cwd: Any = None, run_dir: Path | None = None) -> Path:
    script_path = Path(str(value)).expanduser()
    run_dir = run_dir or _infer_run_dir_from_path(script_path) or _latest_run_dir()
    if run_dir is not None:
        run_dir = run_dir.resolve()
        rel = _relative_from_current_run_artifacts(script_path, run_dir=run_dir)
        if rel is not None:
            candidates = [
                (run_dir / "artifacts" / rel).resolve(),
                (run_dir / rel).resolve(),
            ]
            for candidate in candidates:
                if candidate.exists():
                    return candidate
            return candidates[0]
        if not script_path.is_absolute():
            for candidate in _probe_script_candidates_for_run(script_path, run_dir=run_dir):
                if candidate.exists():
                    return candidate
    if not script_path.is_absolute():
        base_dir = Path(str(cwd)).expanduser() if cwd else Path.cwd()
        candidate = (base_dir / script_path).resolve()
        if run_dir is not None and _is_relative_to_any(candidate, ((Path.cwd() / "artifacts").resolve(),)):
            try:
                rel = candidate.relative_to((Path.cwd() / "artifacts").resolve())
            except ValueError:
                rel = script_path
            run_candidate = (run_dir / "artifacts" / Path(*_strip_nested_run_prefix(tuple(str(part) for part in rel.parts), run_id=run_dir.name))).resolve()
            if run_candidate.exists():
                return run_candidate
        if candidate.exists():
            return candidate
        artifacts_candidate = (Path.cwd() / "artifacts" / script_path).resolve()
        if artifacts_candidate.exists():
            return artifacts_candidate
        return candidate
    return script_path.resolve()


def _probe_script_candidates_for_run(path: Path, *, run_dir: Path) -> list[Path]:
    parts = tuple(str(part) for part in path.parts)
    candidates: list[Path] = []
    short_marker = ("artifacts", "runs", run_dir.name)
    index = _find_part_sequence(parts, short_marker)
    if index >= 0:
        rel_parts = parts[index + len(short_marker) :]
        if rel_parts:
            candidates.append((run_dir / Path(*rel_parts)).resolve())
            if rel_parts[0] == "artifacts" and len(rel_parts) > 1:
                candidates.append((run_dir / "artifacts" / Path(*rel_parts[1:])).resolve())
    candidates.append((run_dir / path).resolve())
    candidates.append((run_dir / "artifacts" / path).resolve())
    # Preserve order while removing duplicates.
    return list(dict.fromkeys(candidates))


def _relative_from_current_run_artifacts(path: Path, *, run_dir: Path) -> Path | None:
    parts = tuple(str(part) for part in path.parts)
    artifact_root = (run_dir / "artifacts").resolve()
    try:
        rel_to_root = path.resolve().relative_to(artifact_root)
        rel_parts = _strip_nested_run_prefix(tuple(str(part) for part in rel_to_root.parts), run_id=run_dir.name)
        return Path(*rel_parts) if rel_parts else Path()
    except (OSError, ValueError):
        pass
    marker = ("artifacts", "runs", run_dir.name, "artifacts")
    index = _find_part_sequence(parts, marker)
    if index >= 0:
        rel_parts = _strip_nested_run_prefix(parts[index + len(marker) :], run_id=run_dir.name)
        if rel_parts:
            return Path(*rel_parts)
        return Path()
    if len(parts) >= 2 and parts[0] == "artifacts" and parts[1] == "runs":
        short_marker = ("artifacts", "runs", run_dir.name)
        index = _find_part_sequence(parts, short_marker)
        if index >= 0:
            rel_parts = parts[index + len(short_marker) :]
            if rel_parts and rel_parts[0] == "artifacts":
                rel_parts = rel_parts[1:]
            rel_parts = _strip_nested_run_prefix(rel_parts, run_id=run_dir.name)
            if rel_parts:
                return Path(*rel_parts)
    return None


def _strip_nested_run_prefix(parts: tuple[str, ...], *, run_id: str) -> tuple[str, ...]:
    if len(parts) >= 4 and parts[0] == "artifacts" and parts[1] == "runs" and parts[2] == run_id and parts[3] == "artifacts":
        return parts[4:]
    if len(parts) >= 3 and parts[0] == "artifacts" and parts[1] == "runs" and parts[2] == run_id:
        return parts[3:]
    if len(parts) >= 3 and parts[0] == "runs" and parts[1] == run_id and parts[2] == "artifacts":
        return parts[3:]
    if len(parts) >= 2 and parts[0] == "runs" and parts[1] == run_id:
        return parts[2:]
    return parts


def _infer_run_dir_from_path(path: Path) -> Path | None:
    parts = tuple(str(part) for part in path.parts)
    index = _find_part_sequence(parts, ("artifacts", "runs"))
    if index >= 0 and index + 2 < len(parts):
        return Path(*parts[: index + 3]).resolve()
    return None


def _latest_run_dir() -> Path | None:
    runs_root = (Path.cwd() / "artifacts" / "runs").resolve()
    if not runs_root.is_dir():
        return None
    candidates = [path for path in runs_root.iterdir() if path.is_dir()]
    if not candidates:
        return None
    return sorted(candidates, key=lambda item: item.stat().st_mtime, reverse=True)[0]


def _safe_relative_path(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return path.name


def _find_part_sequence(parts: tuple[str, ...], sequence: tuple[str, ...]) -> int:
    if not sequence:
        return -1
    lowered = tuple(part.lower() for part in parts)
    needle = tuple(part.lower() for part in sequence)
    for index in range(0, len(lowered) - len(needle) + 1):
        if lowered[index : index + len(needle)] == needle:
            return index
    return -1


def _relative_after_artifacts(path: Path) -> Path:
    parts = tuple(str(part) for part in path.parts)
    for marker in (("artifacts",),):
        index = _find_part_sequence(parts, marker)
        if index >= 0 and index + len(marker) < len(parts):
            return Path(*parts[index + len(marker) :])
    return Path(path.name)


def _unified_diff(before: str, after: str, name: str) -> str:
    before_lines = before.splitlines(keepends=True)
    after_lines = after.splitlines(keepends=True)
    diff_lines = list(
        difflib.unified_diff(
            before_lines,
            after_lines,
            fromfile=f"a/{name}",
            tofile=f"b/{name}",
            lineterm="\n",
        )
    )
    return "".join(diff_lines)[:20000]


def _allowed_local_roots(*, include_tool_roots: bool = False) -> tuple[Path, ...]:
    cwd = Path.cwd().resolve()
    roots = (
        cwd,
        cwd / "artifacts",
        cwd / "docs",
        cwd / "configs",
        cwd / "lab",
        cwd / "scripts",
        cwd / "tests",
    )
    if include_tool_roots:
        roots = roots + _allowed_local_tool_read_roots()
    return tuple(dict.fromkeys(path.resolve() for path in roots))


def _allowed_local_tool_read_roots() -> tuple[Path, ...]:
    roots: list[Path] = []
    env_value = os.environ.get("NETSEC_LOCAL_READ_ROOTS", "")
    for item in env_value.split(os.pathsep):
        text = item.strip()
        if text:
            roots.append(Path(text).expanduser())
    roots.extend(
        [
            Path("/usr/share/metasploit-framework"),
            Path("/usr/share/exploitdb"),
            Path("/usr/share/nuclei-templates"),
        ]
    )
    existing: list[Path] = []
    for root in roots:
        try:
            resolved = root.resolve()
        except OSError:
            continue
        if resolved.exists():
            existing.append(resolved)
    return tuple(existing)


def _is_relative_to_any(path: Path, roots: tuple[Path, ...]) -> bool:
    for root in roots:
        try:
            path.relative_to(root.resolve())
            return True
        except ValueError:
            continue
    return False


def _safe_msf_option_name(value: str) -> str:
    if not value or not all(ch.isalnum() or ch == "_" for ch in value):
        raise ToolExecutionError(f"Unsafe Metasploit option name: {value}")
    return value


def _safe_msf_console_command(command: str) -> str:
    command = command.strip()
    if not command:
        raise ToolExecutionError("Empty Metasploit console command")
    if any(token in command for token in ("\n", "\r", "&&", "||", "`", "$(")):
        raise ToolExecutionError("Unsafe Metasploit console command syntax")
    return command


def _normalize_nmap_profile(value: Any) -> str:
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


def _quote_msf_session_command(command: str) -> str:
    if any(token in command for token in ("\n", "\r", "`", "$(")):
        raise ToolExecutionError("Unsafe target session command syntax")
    return shlex.quote(command)


def _msf_script(commands: list[str]) -> str:
    return "\n".join(commands) + "\n"


def _msf_use(module: Any) -> str:
    text = str(module or "").strip()
    if not text or any(token in text for token in ("\n", "\r", ";", "`", "$(")):
        raise ToolExecutionError(f"Unsafe Metasploit module name: {text}")
    return f"use {text}"


def _msf_set(option: str, value: Any) -> str:
    name = _safe_msf_option_name(str(option))
    return f"set {name} {_msf_option_value(value)}"


def _msf_option_value(value: Any) -> str:
    if isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, (int, float)):
        text = str(value)
    elif isinstance(value, (list, tuple, set)):
        text = ",".join(str(item) for item in value)
    else:
        text = str(value)
    if "\x00" in text or "\n" in text or "\r" in text:
        raise ToolExecutionError("Metasploit option values cannot contain NUL or newlines")
    if text == "":
        return '""'
    if _msf_value_needs_quoting(text):
        escaped = text.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return text


def _msf_value_needs_quoting(text: str) -> bool:
    return any(ch.isspace() for ch in text) or any(ch in text for ch in ('\\', '"', ">", "<", "|", "&", ";", "(", ")"))


def _metasploit_payload_is_generic(payload: Any) -> bool:
    return str(payload or "").strip().lower() in {"cmd/windows/generic", "cmd/unix/generic"}


def _binary(tool: ToolSpec) -> str:
    return tool.binary or tool.id


def _stderr_indicates_execution_failure(stderr: str) -> bool:
    text = str(stderr or "")
    if not text.strip():
        return False
    failure_markers = (
        "Traceback (most recent call last)",
        "OSError:",
        "Address already in use",
        "PermissionError:",
        "FileNotFoundError:",
        "ModuleNotFoundError:",
        "SyntaxError:",
        "ConnectionRefusedError:",
    )
    return any(marker in text for marker in failure_markers)


def _summarize(stdout: str, stderr: str, limit: int = 3000) -> str:
    stdout_text = stdout.strip()
    stderr_text = stderr.strip()
    if _stderr_indicates_execution_failure(stderr_text):
        text = f"STDERR:\n{stderr_text}"
        if stdout_text:
            text += f"\n\nSTDOUT:\n{stdout_text}"
    else:
        text = stdout_text or stderr_text
    if len(text) <= limit:
        return text
    return text[:limit] + "\n...[truncated]"


def json_dumps(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str)
