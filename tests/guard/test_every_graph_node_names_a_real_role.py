"""A node's declared role must be a role the platform can actually route.

Measured 2026-09-21 on the obligation graph: ``decide`` declared
``agent_role="host_pentest"`` while its ``kind`` said ``supervisor`` and the
platform ran its model on the supervisor profile, and ``close`` declared
``host_pentest`` while it is served by the report/recovery lane.  No node
declared ``supervisor`` at all -- so the one step that orders the work said
another lane was doing it.

The declaration is not decorative: it travels into the service call and the
node's execution envelope (``service_handlers._service_node_handler``,
``agent_execution``), and it is what the console shows as who is working.  A
role the graph invents is a role the operator will look for in settings and not
find.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(REPO_ROOT / "services" / "api"))

RUNTIME_PY = REPO_ROOT / "services" / "api" / "netsec_control_plane" / "agent_runtime.py"
SETTINGS_TS = REPO_ROOT / "apps" / "web" / "src" / "features" / "settings" / "settings-support.ts"
RUNTIME_TS = REPO_ROOT / "apps" / "web" / "src" / "types" / "runtime.ts"
CLI_PY = REPO_ROOT / "services" / "api" / "netsec_control_plane" / "cli.py"

#: Roles that are not model routes: a subagent runs on its parent's profile.
_NON_ROUTABLE_ROLES = frozenset({"subagent"})


def _backend_roles() -> set[str]:
    """The roles the runtime accepts, read from the literal it validates against."""

    source = RUNTIME_PY.read_text(encoding="utf-8")
    start = source.find("AgentRuntimeRole = Literal[")
    assert start >= 0, "AgentRuntimeRole is no longer a Literal we can read"
    end = source.find("]", start)
    return set(re.findall(r'"([a-z_]+)"', source[start:end]))


def _console_roles() -> set[str]:
    source = SETTINGS_TS.read_text(encoding="utf-8")
    start = source.find("MODEL_AGENT_ROLES")
    assert start >= 0, "the console has no MODEL_AGENT_ROLES list"
    end = source.find("];", start)
    return set(re.findall(r'"([a-z_]+)"', source[start:end]))


def _console_role_type() -> set[str]:
    """The role union the create-task request is typed with."""

    source = RUNTIME_TS.read_text(encoding="utf-8")
    # ``agent_role`` is also declared as a plain ``string`` on several read models,
    # so find the declaration that is a union of quoted roles.
    for match in re.finditer(r"agent_role:", source):
        end = source.find(";", match.end())
        roles = set(re.findall(r'"([a-z_]+)"', source[match.end():end]))
        if roles:
            return roles
    raise AssertionError("the console's task-create type no longer declares a role union")


def _cli_roles() -> set[str]:
    source = CLI_PY.read_text(encoding="utf-8")
    start = source.find('"--agent-worker-role"')
    assert start >= 0, "the worker CLI has no --agent-worker-role option"
    choices = source.find("choices=(", start)
    end = source.find("),", choices)
    assert choices >= 0 and end >= 0, "the worker role choices are not statically readable"
    return set(re.findall(r'"([a-z_]+)"', source[choices:end]))


def _declared_roles() -> dict[str, str]:
    from netsec_agent_framework.obligation_graph_spec import build_obligation_graph_spec

    return {node.node_id: node.agent_role for node in build_obligation_graph_spec().nodes}


#: node ``kind`` -> the role that implements it.  Kinds that name no single role
#: (a human gate, a skill lane that both distils and reviews) are absent on
#: purpose.  ``report_worker`` and ``evidence_worker`` are the kind spellings of
#: the ``report_writer`` and ``evidence_judge`` roles.
_KIND_ROLE: dict[str, str] = {
    "supervisor": "supervisor",
    "web_asset_worker": "web_asset_intelligence",
    "host_pentest_worker": "host_pentest",
    "host_stage_worker": "host_pentest",
    "evidence_worker": "evidence_judge",
    "report_worker": "report_writer",
    "knowledge_worker": "knowledge",
}


def test_a_node_does_not_name_two_different_lanes() -> None:
    """The original defect: ``decide`` said supervisor in ``kind`` and Host in role."""

    from netsec_agent_framework.obligation_graph_spec import build_obligation_graph_spec

    conflicts = {
        node.node_id: (node.kind, node.agent_role)
        for node in build_obligation_graph_spec().nodes
        if node.kind in _KIND_ROLE and _KIND_ROLE[node.kind] != node.agent_role
    }

    assert conflicts == {}, f"a node names a kind and a role from different lanes: {conflicts}"


def test_a_declared_role_is_one_the_runtime_accepts() -> None:
    unknown = {
        node_id: role
        for node_id, role in _declared_roles().items()
        if role not in _backend_roles()
    }
    assert unknown == {}, f"the graph names roles the runtime does not define: {unknown}"


def test_a_declared_role_is_one_the_operator_can_configure() -> None:
    routable = _console_roles()
    missing = {
        node_id: role
        for node_id, role in _declared_roles().items()
        if role not in routable and role not in _NON_ROUTABLE_ROLES
    }
    assert missing == {}, f"the graph names roles with no model route to set: {missing}"


def test_the_console_lists_every_role_the_runtime_accepts() -> None:
    """One list per side, compared here, so a new role cannot land on one side only."""

    expected = _backend_roles() - _NON_ROUTABLE_ROLES
    listed = _console_roles()
    assert sorted(expected - listed) == [], "the runtime has roles the console cannot configure"
    assert sorted(listed - expected) == [], "the console configures roles the runtime does not have"


def test_the_console_types_the_task_create_role_the_way_the_runtime_defines_it() -> None:
    """The union on the request type must accept every role the runtime accepts."""

    assert sorted(_backend_roles() - _console_role_type()) == []


def test_the_worker_cli_accepts_every_routable_role() -> None:
    expected = _backend_roles() - _NON_ROUTABLE_ROLES
    assert sorted(expected - _cli_roles()) == []
    assert sorted(_cli_roles() - expected) == []


def test_the_scan_is_not_vacuous() -> None:
    assert _backend_roles(), "the runtime role scan found nothing"
    assert _console_roles(), "the console role scan found nothing"
    assert _declared_roles(), "the graph declared no nodes"
