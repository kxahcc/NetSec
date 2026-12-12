from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Mapping
from pathlib import Path
from threading import RLock
from typing import Any

from agent.core.executor import ToolExecutor
from agent.core.models import Decision, PolicyDecision, ToolCall, ToolOutput, ToolSpec
from agent.core.tool_registry import ToolRegistry, _parameters_schema
from agent.storage.evidence import EvidenceStore
from agent.storage.session import SessionStore
from netsec_agent_framework.runtime_v3 import CapabilityPack
from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
)


ExecutorFactory = Callable[[ToolSpec, Any], ToolExecutor]

REVIEWED_MUTATING_TOOL_IDS = frozenset(
    {
        "activemq_openwire_command_probe",
        "browser_verify",
        "evil_winrm_connect_check",
        "file_edit_patch",
        "hydra_configured_credential_check",
        "hydra_wordlist_brute",
        "impacket_psexec",
        "kali_bash_exec",
        "local_file_write_artifact",
        "local_shell_command",
        "metasploit_exploit",
        "metasploit_module_run",
        "metasploit_session_action",
        "notify_send",
        "phpggc_generate",
        "poc_sandbox_run",
        "proxy_request",
        "python_probe_runner",
        "target_shell_command",
        "webshell_probe",
        "xfreerdp_connect_check",
        "ysoserial_generate",
    }
)


def _reviewed_effect(tool: ToolSpec) -> EffectClass:
    if (
        tool.mutates_target_state
        or tool.requires_human_gate
        or tool.risk_level == "critical"
        or tool.id in REVIEWED_MUTATING_TOOL_IDS
    ):
        return EffectClass.EXTERNAL_SIDE_EFFECT
    return EffectClass.READ_ONLY


def _reviewed_effect_policy(tool: ToolSpec) -> dict[str, Any]:
    if "method" not in tool.input_schema:
        return {}
    return {
        "effect_policy": {
            "argument": "method",
            "default_argument": "GET",
            "default_effect": "external_side_effect",
            "rules": [
                {
                    "values": ["GET", "HEAD", "OPTIONS"],
                    "effect_class": "read_only",
                }
            ],
        }
    }


def _domain_pack_for_category(category: str) -> str:
    category = category.casefold()
    if category in {
        "target_discovery",
        "discovery",
        "service_enumeration",
        "dns_enumeration",
        "host_surface_enumeration",
        "network_expansion",
        "tls_analysis",
        "cloud_assets",
        "passive_osint",
    }:
        return "reviewed-network"
    if category in {
        "web_enumeration",
        "web_validation",
        "browser_validation",
        "api_testing",
        "zap_analysis",
        "proxy_tunnel",
        "secret_scanning",
        "token_analysis",
        "boundary_detection",
        "vulnerability_validation",
        "custom_probe",
        "wordlist_generation",
        "out_of_band_validation",
        "oob_interaction",
        "vulnerability_intelligence",
    }:
        return "reviewed-web"
    if category in {
        "exploit_framework",
        "exploit_generation",
        "payload_generation",
        "poc_validation",
        "attack_chain_orchestration",
    }:
        return "reviewed-offense"
    if category in {
        "credential_testing",
        "credential_planning",
        "offline_analysis",
        "windows_credential",
    }:
        return "reviewed-credentials"
    if category in {
        "windows_enumeration",
        "windows_access",
        "windows_remote_exec",
        "database_client",
    }:
        return "reviewed-host"
    if category in {
        "knowledge_memory",
        "knowledge_lookup",
        "skill_memory",
        "agent_coordination",
        "governance",
        "tool_registry",
        "execution_history",
        "integration_notification",
        "test_identity",
    }:
        return "reviewed-platform"
    return "reviewed-analysis"


def _scope_type(tool: ToolSpec) -> str:
    keys = {str(item).casefold() for item in tool.input_schema}
    if keys & {"target", "targets", "url", "urls_or_hosts", "host", "endpoint"}:
        return "network"
    if keys & {"path", "file", "workspace", "cwd"}:
        return "workspace"
    return "none"


def _semantic_input_schema(tool: ToolSpec) -> dict[str, Any]:
    schema = _parameters_schema(tool)
    properties = schema.get("properties")
    properties = properties if isinstance(properties, Mapping) else {}
    required = {
        str(item) for item in schema.get("required", ()) if str(item).strip()
    }
    return {
        str(name): {
            **dict(field),
            "required": str(name) in required,
        }
        for name, field in properties.items()
        if isinstance(field, Mapping)
        and str(name).casefold()
        not in {
            "reason",
            "cleanup_for",
            "mutation_id",
            "session_id",
            "obligation_id",
            "claim_repair",
            "settlement",
        }
    }


def _observation_from_tool_output(
    tool: ToolSpec,
    output: ToolOutput,
) -> Mapping[str, Any]:
    failed = bool(output.returncode) or str(output.status).casefold() in {
        "error",
        "failed",
        "blocked",
        "canceled",
        "cancelled",
    }
    summary = output.summary or output.stdout or output.stderr or tool.notes or tool.id
    return {
        "kind": "reviewed_tool_result",
        "status": "error" if failed else "ok",
        "summary": str(summary)[:4000],
        "payload": {
            "tool_id": tool.id,
            "binary": tool.binary,
            "category": tool.category,
            "command": list(output.command),
            "stdout": output.stdout,
            "stderr": output.stderr,
            "parsed_findings": [dict(item) for item in output.parsed_findings],
            "raw_status": output.status,
        },
    }


class ReviewedToolBridge:
    """Adapt reviewed V2 ToolSpecs into V3 capability packs."""

    def __init__(
        self,
        *,
        registry: ToolRegistry,
        workspace: Path,
        executor_factory: ExecutorFactory | None = None,
    ) -> None:
        self.registry = registry
        self.workspace = workspace
        self.executor_factory = executor_factory
        self._executors: dict[str, ToolExecutor] = {}
        self._lock = RLock()
        if executor_factory is not None:
            self._supported_tool_ids = frozenset(
                tool.id for tool in registry.list(include_hidden=False)
            )
        else:
            probe_store = EvidenceStore(
                workspace / "reviewed-tools",
                run_id="_probe",
            )
            probe = ToolExecutor(probe_store, dry_run=True, registry=registry)
            self._supported_tool_ids = probe.supported_tool_ids

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        workspace: Path,
        executor_factory: ExecutorFactory | None = None,
    ) -> ReviewedToolBridge:
        return cls(
            registry=ToolRegistry.from_file(path),
            workspace=workspace,
            executor_factory=executor_factory,
        )

    def _executor_for(self, tool: ToolSpec, task: Any) -> ToolExecutor:
        run_id = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(task.task_id))[:120]
        with self._lock:
            existing = self._executors.get(run_id)
            if existing is not None:
                return existing
            evidence = EvidenceStore(self.workspace / "reviewed-tools", run_id=run_id)
            session = SessionStore(evidence.run_dir, run_id)
            executor = (
                self.executor_factory(tool, task)
                if self.executor_factory is not None
                else ToolExecutor(
                    evidence,
                    dry_run=False,
                    session_store=session,
                    registry=self.registry,
                )
            )
            self._executors[run_id] = executor
            return executor

    def packs(self) -> tuple[CapabilityPack, ...]:
        grouped: dict[str, list[tuple[ToolSpec, CapabilityDescriptor]]] = defaultdict(list)
        for tool in self.registry.list(include_hidden=False):
            if (
                tool.id not in self._supported_tool_ids
                and not tool.policy.get("command_template")
            ):
                continue
            pack_id = _domain_pack_for_category(tool.category)
            capability_id = f"native.{tool.id}"[:160]
            input_schema = _semantic_input_schema(tool)
            effect_class = _reviewed_effect(tool)
            effect_metadata = _reviewed_effect_policy(tool)
            supports_cleanup = bool(effect_metadata) or (
                effect_class != EffectClass.READ_ONLY
            )
            descriptor = CapabilityDescriptor(
                capability_id=capability_id,
                domains=tuple(dict.fromkeys((tool.category, pack_id))),
                description=(tool.notes or f"Reviewed {tool.category} adapter: {tool.id}")[:2000],
                input_schema=input_schema,
                effect_class=effect_class,
                requires_scope=_scope_type(tool) != "none",
                scope_type=_scope_type(tool),
                supports_cleanup=supports_cleanup,
                provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
                risk=tool.risk_level if tool.risk_level in {"low", "medium", "high", "critical"} else "medium",
                timeout_seconds=tool.timeout_seconds,
                cost_class="local",
                metadata={
                    "binary": tool.binary,
                    "reviewed_tool_id": tool.id,
                    "output_parser": str(tool.output_parser or ""),
                    "evidence_shapes": list(tool.evidence_shapes),
                    **effect_metadata,
                },
            )
            grouped[pack_id].append((tool, descriptor))

        packs: list[CapabilityPack] = []
        for pack_id, rows in sorted(grouped.items()):
            handlers: dict[str, Mapping[CapabilityProviderKind, Callable[..., Mapping[str, Any]]]] = {}
            for tool, descriptor in rows:
                def handler(
                    arguments: Mapping[str, Any],
                    task: Any,
                    provider: CapabilityProviderKind,
                    *,
                    _tool: ToolSpec = tool,
                ) -> Mapping[str, Any]:
                    del provider
                    call_arguments = {
                        str(key): value
                        for key, value in arguments.items()
                        if str(key).casefold()
                        not in {
                            "reason",
                            "cleanup_for",
                            "mutation_id",
                            "session_id",
                            "obligation_id",
                            "claim_repair",
                            "settlement",
                        }
                    }
                    executor = self._executor_for(_tool, task)
                    decision = PolicyDecision(
                        decision=Decision.ALLOW,
                        reasons=(),
                        tool_call=ToolCall(
                            tool_id=_tool.id,
                            arguments=call_arguments,
                            reason=str(arguments.get("reason") or ""),
                        ),
                    )
                    return _observation_from_tool_output(
                        _tool,
                        executor.execute(_tool, decision),
                    )

                handlers[descriptor.capability_id] = {
                    CapabilityProviderKind.PYTHON_RUNTIME: handler,
                }
            packs.append(
                CapabilityPack(
                    CapabilityPackDefinition(
                        pack_id=pack_id,
                        domains=tuple(sorted({row[0].category for row in rows})),
                        description=f"Reviewed native tool adapters for {pack_id}.",
                        capabilities=tuple(row[1] for row in rows),
                    ),
                    {},
                    capability_handlers=handlers,
                )
            )
        return tuple(packs)


__all__ = ["ReviewedToolBridge"]
