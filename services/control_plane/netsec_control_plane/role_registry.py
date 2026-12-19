"""What a role is for: a domain, the surface it may work, and the lane that proves it (C23).

A role used to be a tool-group whitelist, which meant "add a new domain" walked into the
graph: the node ids, the evidence standard and the tool groups were edited in three places.
The design (review 03, decision set) asks for the opposite -- a role is a *professional
division*: it owns a domain, it is equipped for that domain's evidence, and it proves
through the lane that owns that evidence.  Adding white-box, supply-chain or identity work
should be adding an entry here (plus its equipment), never re-wiring the obligation graph.

Two things the registry makes explicit rather than silent:

* a **domain with no lane** is not routed somewhere else; asking for it produces the named
  gap ``lane_not_built_for_domain:<domain>`` (the caller keeps that token);
* the domains the design names but that are **not built yet** are listed as extension
  points, so "we do not do this yet" is a statement rather than an omission.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AgentRole:
    """One professional division: the domain it owns and the lane that proves it."""

    domain: str
    lane: str
    node_id: str
    capability_surface: str
    evidence_owner: str


#: The lanes that exist today.  ``web`` and ``host`` are the two the disposal layer ships;
#: both enter through the Host stage today, and what differs is the evidence each owns.
ROLES: dict[str, AgentRole] = {
    "recon": AgentRole(
        domain="recon",
        lane="recon",
        # The graph node whose behaviour serves this lane.  It used to be the name
        # of a node that no graph emits any more, so the lane was routed by a
        # vocabulary the graph had already left behind.
        node_id="enumerate",
        capability_surface=(
            "Mapping facts: which units exist, what they run, and which of them carry risk "
            "worth disposing.  Its obligations close on recorded observation."
        ),
        evidence_owner="observation",
    ),
    "web": AgentRole(
        domain="web",
        lane="web",
        node_id="prove",
        capability_surface=(
            "Web application proof: request/response readback, differentials, session and "
            "browser-executed effects on an approved endpoint."
        ),
        evidence_owner="lane:web",
    ),
    "host": AgentRole(
        domain="host",
        lane="host",
        node_id="prove",
        capability_surface=(
            "Host proof: port and service facts, authentication surfaces, command primitives "
            "and their impact on an approved service."
        ),
        evidence_owner="lane:host",
    ),
}

#: Domains the design names as future divisions.  They are *not* routed: an obligation in
#: one of them gets the named gap until its equipment and evidence standard exist.
EXTENSION_DOMAINS: tuple[str, ...] = ("whitebox", "supply_chain", "identity")


def role_for_domain(domain: str) -> AgentRole | None:
    """The role that owns this domain, or ``None`` when no lane proves it yet."""

    return ROLES.get(str(domain or "").strip().lower())


def capability_surface(domain: str) -> str:
    """One sentence describing what the domain's role is equipped to prove."""

    role = role_for_domain(domain)
    return role.capability_surface if role else ""


def extension_points() -> tuple[str, ...]:
    """Domains named by the design but not yet routing (kept visible on purpose)."""

    return tuple(sorted(set(EXTENSION_DOMAINS) - set(ROLES)))
