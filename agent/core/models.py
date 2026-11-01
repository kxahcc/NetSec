from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class Decision(str, Enum):
    ALLOW = "allow"
    REQUIRE_CONFIRMATION = "require_confirmation"
    MODIFY = "modify"
    BLOCK = "block"


@dataclass(frozen=True)
class Scope:
    allowed_hosts: tuple[str, ...]
    denied_hosts: tuple[str, ...] = ()
    #: Exact ``host:port`` endpoints. Empty means the host-level scope is the
    #: finest boundary the operator declared (for example an IP or root-domain).
    allowed_endpoints: tuple[str, ...] = ()
    allow_subnet_targets: bool = False
    max_hosts_per_run: int = 1


@dataclass(frozen=True)
class RunConfig:
    mode: str
    output_dir: Path
    require_human_gate_for: tuple[str, ...] = ()
    subagent_fanout_min_channels: int = 2
    subagent_fanout_max_groups: int = 4
    # the model proposes the next step at the declared branch points and the
    # platform validates it against the legal set (with the deterministic route as
    # the fallback).  The shipped defaults already said ``true``; this dataclass
    # defaulted to ``false``, so a config that did not mention the key turned the
    # model off -- the exact "node routing default-off" the item names.
    model_routing: bool = True
    max_llm_turns: int = 16
    context_token_budget: int = 131072
    transcript_compaction_message_threshold: int = 48
    transcript_compaction_recent_messages: int = 24
    transcript_compaction_high_watermark_tokens: int = 64000
    tool_schema_mode: str = "native_dynamic"
    tool_client_mode: str = "native"
    mcp_client_mode: str = "native"
    mcp_remote_url: str | None = None
    mcp_stdio_command: tuple[str, ...] = ()
    auto_skill_search: bool = True
    max_auto_skills: int = 3
    auto_knowledge_search: bool = True
    max_auto_knowledge: int = 3
    interactive_attack_surface_selection: bool = True
    attack_surface_focus: str | None = None
    interactive_control_strategy_selection: bool = True
    control_strategy: str | None = None
    interactive_l4_command_selection: bool = True
    l4_command: str | None = None
    interactive_impact_goal_selection: bool = True
    impact_goal: str | None = None
    tool_output_analysis_enabled: bool = True
    tool_output_analysis_mode: str = "target_facing"
    tool_output_analysis_max_chars: int = 6000
    flow_judge_enabled: bool = True
    flow_judge_max_chars: int = 5000


@dataclass(frozen=True)
class LLMConfig:
    provider: str
    base_url: str
    api_path: str
    model: str
    auth_env: str
    backend: str = "auto"
    max_output_tokens: int | None = None
    reasoning_effort: str | None = None
    timeout_seconds: float | None = None
    max_retries: int | None = None
    local_fallback: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LabConfig:
    name: str
    manifest: Path | None = None


@dataclass(frozen=True)
class MetasploitRuntimeConfig:
    enabled: bool = True
    adapter: str = "rpc"
    auto_start_rpc: bool = True
    host: str = "127.0.0.1"
    port: int = 55552
    ssl: bool = False
    uri: str = "/api/"
    username: str = "msf"
    password_env: str = "MSF_RPC_PASS"
    password: str = ""
    workspace: str = "netsec-agent"
    timeout_seconds: int = 120


@dataclass(frozen=True)
class BurpRuntimeConfig:
    enabled: bool = False
    base_url: str = "http://127.0.0.1:1337"
    api_key: str = ""
    api_key_env: str = "NETSEC_BURP_API_KEY"
    request_timeout_seconds: int = 30


@dataclass(frozen=True)
class ZapRuntimeConfig:
    enabled: bool = False
    base_url: str = "http://127.0.0.1:8080"
    api_key: str = ""
    api_key_env: str = "NETSEC_ZAP_API_KEY"
    request_timeout_seconds: int = 60


@dataclass(frozen=True)
class IntegrationsConfig:
    metasploit: MetasploitRuntimeConfig = field(default_factory=MetasploitRuntimeConfig)
    burp: BurpRuntimeConfig = field(default_factory=BurpRuntimeConfig)
    zap: ZapRuntimeConfig = field(default_factory=ZapRuntimeConfig)


@dataclass(frozen=True)
class NetworkContextRuntimeConfig:
    mode: str = "builtin_direct_http"
    html_search_url: str = "https://duckduckgo.com/html/"
    untrusted_by_default: bool = True
    import_to_knowledge: bool = True
    ttl_seconds: int = 604800


@dataclass(frozen=True)
class AppConfig:
    lab: LabConfig
    run: RunConfig
    scope: Scope
    llm: LLMConfig
    integrations: IntegrationsConfig = field(default_factory=IntegrationsConfig)
    network_context: NetworkContextRuntimeConfig = field(default_factory=NetworkContextRuntimeConfig)


@dataclass(frozen=True)
class ToolSpec:
    id: str
    binary: str
    category: str
    phases: tuple[str, ...]
    risk_level: str
    timeout_seconds: int
    max_timeout_seconds: int | None = None
    input_schema: dict[str, Any] = field(default_factory=dict)
    output_parser: str | None = None
    min_mode: str | None = None
    direct_execution_from_mode: str | None = None
    visible_to_llm: bool = True
    requires_human_gate: bool = False
    requires_policy_decision: bool = False
    requires_adapter: bool = False
    requires_review: bool = False
    policy: dict[str, Any] = field(default_factory=dict)
    notes: str | None = None
    retry_strategies: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()
    preconditions: tuple[str, ...] = ()
    evidence_shapes: tuple[str, ...] = ()
    mutates_target_state: bool = False
    repeatable: bool = True
    auth_requirement: str = "none"


@dataclass(frozen=True)
class ToolCall:
    tool_id: str
    arguments: dict[str, Any]
    reason: str = ""
    risk: str | None = None
    phase: str | None = None


@dataclass(frozen=True)
class PolicyDecision:
    decision: Decision
    reasons: tuple[str, ...]
    tool_call: ToolCall
    modified_arguments: dict[str, Any] | None = None

    @property
    def approved(self) -> bool:
        return self.decision in {Decision.ALLOW, Decision.MODIFY}


@dataclass(frozen=True)
class ToolOutput:
    tool_id: str
    command: tuple[str, ...]
    status: str
    returncode: int | None
    stdout: str
    stderr: str
    started_at: str
    ended_at: str
    artifact_paths: tuple[str, ...] = ()
    parsed_findings: tuple[dict[str, Any], ...] = ()
    summary: str = ""
    request_arguments: dict[str, Any] = field(default_factory=dict)
