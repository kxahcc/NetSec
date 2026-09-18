"""The graph this product runs -- one graph, chosen by the code, not by the shell.

Until 2026-09-18 this module also carried the 16-node / 67-edge methodology graph and an
environment variable that chose between the two.  That made "which orchestration is live?"
an environment fact: a restart that did not set the variable silently ran the old graph
for three minutes while the readings looked like a fix that had not taken effect
(measured 2026-09-18; the history is in docs/v2).  A second compilable graph is not a
fallback; it is a second product, and the name of the variable that used to select it is
deliberately not repeated here so that a scan for it stays meaningful.

The methodology graph is gone.  What it expressed -- which of a pentest's stages runs in
what order -- is now a property of the obligation ledger (see ``obligation_graph_spec``),
where the *model* orders the work and every unit x class must reach a terminal state.
``build_netsec_v2_migration_plan`` stays: it is a reading about the LangChain/LangGraph
adapters, not a graph.
"""

from __future__ import annotations

from .models import AgentFrameworkMigrationPlan, AgentGraphSpec


def canonical_graph_spec() -> AgentGraphSpec:
    """The one graph this product runs."""

    from .obligation_graph_spec import build_obligation_graph_spec

    return build_obligation_graph_spec()


def build_netsec_v2_migration_plan() -> AgentFrameworkMigrationPlan:
    return AgentFrameworkMigrationPlan(
        mandatory_direction=(
            "Migrate agent orchestration, tool/prompt/retrieval glue, and Host stage control flow onto "
            "LangGraph/LangChain adapters while preserving NetSec first-party safety and evidence contracts."
        ),
        keep_first_party=(
            "ScopePolicySnapshot and asset approval gates",
            "PolicyEngine, ScopeGuard and Human Gate",
            "EvidenceStore, evidence levels, report/recovery semantics",
            "ToolRegistry metadata, native Tool Runtime execution and parser contracts",
            "Skill lifecycle review states and secret/target/evidence checks",
            "Knowledge trust/TTL/citation policy",
        ),
        migrate_to_langgraph=(
            "Supervisor routing over the obligation ledger (enumerate / decide / prove / verify / close)",
            "Web Asset Intelligence worker graph",
            "Host Pentest L1/L2/L3/Command Primitive/L4/L5 stage graph",
            "repair/retry/fork/resume conditional control flow",
            "worker pool task claiming and checkpointable state transitions",
        ),
        migrate_to_langchain=(
            "role-level chat model adapters and fallback routes",
            "PromptTemplate-backed system/role/task prompts",
            "Tool Runtime bootstrap tools as LangChain tools",
            "Knowledge retriever adapters returning cited Documents",
            "Runnable/LCEL chains for context build, retrieval, planning and evidence judging",
        ),
        host_stage_policy=(
            "Treat the existing Host proof-loop as implementation material to migrate into the unified V2 Host stage, "
            "not as an isolated product version."
        ),
        immediate_work_items=(
            "Add LangGraph/LangChain dependencies and framework status checks.",
            "Compile the canonical V2 graph when dependencies are installed.",
            "Wrap native Tool Runtime bootstrap calls as LangChain tools.",
            "Wrap Knowledge Gateway search as a LangChain retriever/Runnable with citation metadata.",
            "Move Host stage planning from monolithic RunOrchestrator branches into LangGraph nodes incrementally.",
        ),
        risks=(
            "Directly exposing framework internals to API/UI would make later upgrades brittle.",
            "Moving attack tools into generic LangChain tools without NetSec policy/evidence wrappers would weaken safety and audit.",
            "Migrating Host Pentest in bounded slices preserves working proof-loop behavior while replacing the old isolated runtime shell.",
        ),
    )
