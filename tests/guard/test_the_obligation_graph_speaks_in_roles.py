"""The graph's roles are dispatched by role, not by the name of a node it no longer has.

The obligation graph names its five nodes after roles (enumerate / decide / prove /
verify / close).  The bridge used to be keyed on legacy node names -- the node that
implemented the behaviour before the graph changed -- and a seam module
(``obligation_role_dispatch``) translated a role into that legacy name on the way in.
That left two vocabularies for one fact: the spec, the ledger and the console spoke
roles, while every dispatch branch spoke a name that no graph emits any more.  A
branch could be edited on one side of the seam and read from the other.

The seam is deleted.  This guard reads the product sources and fails when:

* a role -> legacy-node table comes back,
* a graph node stops declaring the service it reaches (that declaration is what
  replaced the table's second column),
* or a dispatch branch goes back to keying on a legacy node name.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVICES = REPO_ROOT / "services"
BRIDGE = SERVICES / "control_plane" / "netsec_control_plane" / "agent_framework_bridge.py"
FRAMEWORK = SERVICES / "control_plane" / "netsec_agent_framework"

#: role -> the legacy node whose behaviour used to implement it.
LEGACY_NODE_FOR_ROLE = {
    "enumerate": "web_surface_assessment",
    "decide": "target_selection",
    "prove": "host_pentest",
    "verify": "evidence_judge",
    "close": "report_recovery",
}

_ROLE_BRANCH = re.compile(r'call\.node_id == "([a-z_]+)"')


def _python_sources(root: Path) -> list[Path]:
    return [path for path in root.rglob("*.py") if "__pycache__" not in path.parts]


def test_no_module_maps_a_role_onto_a_legacy_node() -> None:
    assert not (FRAMEWORK / "obligation_role_dispatch.py").exists(), (
        "the role -> legacy-node seam is back; a role node would present itself to the "
        "bridge under a name the graph does not use"
    )
    offenders = [
        path.relative_to(REPO_ROOT).as_posix()
        for path in _python_sources(SERVICES)
        if "LEGACY_NODE_FOR_ROLE" in path.read_text(encoding="utf-8")
    ]
    assert offenders == [], f"a role -> legacy-node table is back in {offenders}"


def test_every_graph_node_declares_the_service_it_reaches() -> None:
    import sys

    sys.path.insert(0, str(FRAMEWORK))
    from netsec_agent_framework.obligation_graph_spec import build_obligation_graph_spec  # noqa: PLC0415

    spec = build_obligation_graph_spec()
    missing = [node.node_id for node in spec.nodes if not str(node.netsec_service or "").strip()]
    assert missing == [], (
        f"nodes {missing} reach no declared service; the deleted seam used to supply it"
    )


#: The four role nodes the bridge has an explicit branch for.  ``close`` is served by the
# caller's own final branch (the report/recovery summary), which is what it did before the
# seam was deleted, so the guard only requires that no branch names it by a legacy key.
_ROLES_WITH_BRANCHES = ("enumerate", "decide", "prove", "verify")


def test_the_bridge_dispatches_each_role_by_its_role_name() -> None:
    source = BRIDGE.read_text(encoding="utf-8")
    keys = set(_ROLE_BRANCH.findall(source))
    for role, legacy in LEGACY_NODE_FOR_ROLE.items():
        assert legacy not in keys, (
            f"the bridge still dispatches on the legacy node name {legacy!r} "
            f"(the graph's node is {role!r})"
        )
    for role in _ROLES_WITH_BRANCHES:
        assert role in keys, f"no dispatch branch serves the {role!r} node"


def test_a_plan_names_its_lane_by_a_node_the_graph_has() -> None:
    """``prove`` re-enters the caller under the lane's node id, so that id has to be a
    node the bridge knows -- and the graph's own vocabulary is the only one left."""

    import sys

    sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
    from netsec_control_plane.role_registry import ROLES  # noqa: PLC0415

    keys = set(_ROLE_BRANCH.findall(BRIDGE.read_text(encoding="utf-8")))
    unknown = sorted({role.node_id for role in ROLES.values()} - keys)
    assert unknown == [], (
        f"a lane routes to node(s) {unknown}, which the bridge does not dispatch on"
    )
