from __future__ import annotations

from importlib import metadata, util

from .models import AgentFrameworkComponent, AgentFrameworkStatus


_COMPONENTS: tuple[tuple[str, str, bool, str], ...] = (
    (
        "langchain",
        "langchain",
        True,
        "Model/provider abstractions, agent integrations, Runnable/LCEL ecosystem and high-level glue.",
    ),
    (
        "langchain_core",
        "langchain_core",
        True,
        "PromptTemplate, Runnable, Tool, Document and retriever primitives used by framework adapters.",
    ),
    (
        "langchain_community",
        "langchain_community",
        False,
        "Community connectors for optional search, loaders and third-party integrations.",
    ),
    (
        "langgraph",
        "langgraph",
        True,
        "StateGraph runtime for supervisor, multi-worker routing, checkpointable control flow and resume/fork.",
    ),
    (
        "langgraph_checkpoint_sqlite",
        "langgraph.checkpoint.sqlite",
        True,
        "Durable local checkpoint/resume/fork storage used by the default Windows/Kali standalone deployment.",
    ),
    (
        "langgraph_checkpoint_postgres",
        "langgraph.checkpoint.postgres",
        False,
        "Production PostgreSQL checkpoint backend for multi-process deployments.",
    ),
)

_DISTRIBUTIONS = {
    "langgraph_checkpoint_sqlite": "langgraph-checkpoint-sqlite",
    "langgraph_checkpoint_postgres": "langgraph-checkpoint-postgres",
}


def detect_agent_framework_stack() -> AgentFrameworkStatus:
    components = tuple(_component_status(*item) for item in _COMPONENTS)
    required_ready = all(item.installed for item in components if item.required)
    notes = []
    if required_ready:
        notes.append("LangGraph/LangChain runtime dependencies are importable.")
    else:
        notes.append("Install requirements.txt before enabling LangGraph-backed execution.")
    notes.append(
        "NetSec Scope, Policy, Evidence, Tool Runtime, Knowledge and Skill contracts remain first-party boundaries."
    )
    return AgentFrameworkStatus(
        ready=required_ready,
        components=components,
        notes=tuple(notes),
    )


def _component_status(
    name: str,
    import_name: str,
    required: bool,
    purpose: str,
) -> AgentFrameworkComponent:
    try:
        installed = util.find_spec(import_name) is not None
    except (ImportError, ModuleNotFoundError):
        installed = False
    distribution = _DISTRIBUTIONS.get(name, import_name.replace("_", "-"))
    version = ""
    if installed:
        try:
            version = metadata.version(distribution)
        except metadata.PackageNotFoundError:
            version = ""
    status = "ready" if installed else ("missing" if required else "optional_missing")
    remediation = "" if installed else f"Install Python dependency `{distribution}` from requirements.txt."
    return AgentFrameworkComponent(
        name=name,  # type: ignore[arg-type]
        import_name=import_name,
        required=required,
        installed=installed,
        version=version,
        purpose=purpose,
        status=status,  # type: ignore[arg-type]
        remediation=remediation,
    )
