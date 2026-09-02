from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


AgentFrameworkComponentName = Literal[
    "langchain_core",
    "langgraph",
    "langgraph_checkpoint_sqlite",
    "langgraph_checkpoint_postgres",
]

AgentGraphNodeKind = Literal[
    "supervisor",
    "human_gate",
    "web_asset_worker",
    "host_pentest_worker",
    "host_stage_worker",
    "knowledge_worker",
    "skill_worker",
    "evidence_worker",
    "report_worker",
]


class AgentFrameworkComponent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: AgentFrameworkComponentName
    import_name: str
    required: bool = True
    installed: bool = False
    version: str = ""
    purpose: str
    status: Literal["ready", "missing", "optional_missing"] = "missing"
    remediation: str = ""


class AgentFrameworkStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_framework_status/1"] = "netsec.agent_framework_status/1"
    target_runtime: Literal["langgraph_langchain"] = "langgraph_langchain"
    ready: bool = False
    components: tuple[AgentFrameworkComponent, ...] = Field(default_factory=tuple)
    notes: tuple[str, ...] = Field(default_factory=tuple)


class AgentGraphNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str
    title: str
    kind: AgentGraphNodeKind
    agent_role: str
    owns_tools: bool = False
    owns_attack_tools: bool = False
    state_reads: tuple[str, ...] = Field(default_factory=tuple)
    state_writes: tuple[str, ...] = Field(default_factory=tuple)
    netsec_service: str = ""
    framework_target: Literal["langgraph_node"] = "langgraph_node"
    notes: tuple[str, ...] = Field(default_factory=tuple)


class AgentGraphEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str
    target: str
    condition: str = ""
    gate: str = ""
    framework_target: Literal[
        "langgraph_edge",
        "langgraph_conditional_edge",
        "langgraph_send",
    ] = "langgraph_edge"
    # For ``langgraph_send``: the multiple nodes this edge fans out to. The
    # ``target`` field is ignored in that mode (kept for a stable primary id).
    fanout_targets: tuple[str, ...] = Field(default_factory=tuple)
    # Declarative evidence predicate for a migration edge: a human/machine
    # readable condition over state/evidence refs that must hold before this
    # edge is taken. Declaration only for V2-D; v4 enforces it at runtime.
    evidence_predicate: str = ""


class AgentGraphSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_graph_spec/1"] = "netsec.agent_graph_spec/1"
    graph_id: str
    title: str
    entrypoint: str
    terminal_nodes: tuple[str, ...] = Field(default_factory=tuple)
    state_contract: dict[str, str] = Field(default_factory=dict)
    nodes: tuple[AgentGraphNode, ...] = Field(default_factory=tuple)
    edges: tuple[AgentGraphEdge, ...] = Field(default_factory=tuple)
    invariants: tuple[str, ...] = Field(default_factory=tuple)
    long_task_capabilities: tuple[str, ...] = Field(default_factory=tuple)
    state_lanes: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    human_interrupts: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    checkpoint_policy: dict[str, Any] = Field(default_factory=dict)
    framework_target: Literal["langgraph_state_graph"] = "langgraph_state_graph"
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentFrameworkMigrationPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.agent_framework_migration/1"] = "netsec.agent_framework_migration/1"
    current_phase: Literal["adapter_alpha", "graph_runtime", "host_runtime_migration", "beta"] = "adapter_alpha"
    mandatory_direction: str
    keep_first_party: tuple[str, ...] = Field(default_factory=tuple)
    migrate_to_langgraph: tuple[str, ...] = Field(default_factory=tuple)
    migrate_to_langchain: tuple[str, ...] = Field(default_factory=tuple)
    host_stage_policy: str
    immediate_work_items: tuple[str, ...] = Field(default_factory=tuple)
    risks: tuple[str, ...] = Field(default_factory=tuple)
