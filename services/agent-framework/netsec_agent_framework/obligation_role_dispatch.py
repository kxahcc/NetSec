"""Which legacy node serves each obligation-graph role (the switch's single seam).

The runtime dispatches a node by its ``node_id``: every branch in the
control-plane bridge is keyed on a legacy node name, so replacing the graph
"all at once" would leave all of them dead and the five new roles unserved.

This module is the seam that makes the switch incremental and reversible: a role
node presents itself to the bridge as the legacy node that already implements the
behaviour, so the existing (tested) branches serve the new graph while the role
vocabulary is what the spec, the console and the obligation ledger use.

The mapping is deliberately total and small.  When the legacy branches are
eventually deleted (the next step), this table is the one place that names them,
so the deletion is a single edit plus a guard.
"""

from __future__ import annotations

from .obligation_graph_spec import CLOSE, DECIDE, ENUMERATE, PROVE, VERIFY

#: Services the legacy nodes declare, so a role node that declares none still
#: reaches the right platform service.
LEGACY_SERVICE_FOR_ROLE: dict[str, str] = {
    ENUMERATE: "netsec_web_intel_agent.web_surface",
    DECIDE: "netsec_control_plane.asset_review",
    PROVE: "agent.core.orchestrator",
    VERIFY: "netsec_control_plane.host_evidence",
    CLOSE: "netsec_control_plane.reporting",
}

#: role -> the legacy node whose behaviour implements it.
LEGACY_NODE_FOR_ROLE: dict[str, str] = {
    # Observations become obligations: the surface assessment already produces
    # exactly those observations.
    ENUMERATE: "web_surface_assessment",
    # The model owns the order; target selection is the existing place where the
    # platform records a chosen set of work.
    DECIDE: "target_selection",
    # The tool loop that proves one obligation is the host pentest node.
    PROVE: "host_pentest",
    # Verification is the evidence judge, which already writes terminal states
    # and gaps through the judgement ledger.
    VERIFY: "evidence_judge",
    # Closing is report recovery: it ends the run and hands the report to the
    # outer lifecycle.
    CLOSE: "report_recovery",
}


def is_obligation_role(node_id: str) -> bool:
    return str(node_id or "").strip() in LEGACY_NODE_FOR_ROLE


def dispatch_target(node_id: str, netsec_service: str = "") -> tuple[str, str]:
    """The ``(node_id, netsec_service)`` the bridge should receive.

    A legacy node is returned unchanged; a role resolves to its legacy node.  The
    service stays whatever the spec declared unless the role's legacy node is the
    only thing that knows the service, in which case the caller passes the legacy
    service explicitly through ``LEGACY_SERVICE_FOR_ROLE``.
    """

    key = str(node_id or "").strip()
    legacy = LEGACY_NODE_FOR_ROLE.get(key)
    if not legacy:
        return (key, netsec_service)
    return (legacy, LEGACY_SERVICE_FOR_ROLE.get(key, netsec_service))
