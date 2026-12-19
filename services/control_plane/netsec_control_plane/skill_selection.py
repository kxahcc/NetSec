"""Deterministic node-level Skill selection.

Three tiers, all derived from data the node already has (never from a target
name):

* ``contract`` -- Skills the node's stage, technology, service and vulnerability
  families select deterministically.  They are presented as this node's
  methodology: follow them, or say why they do not apply.
* ``recommended`` -- weaker matches, offered with their reason so the model can
  accept (``skill_load``) or ignore them without spending a search on them.
* on demand -- the full approved library stays reachable through
  ``skill_search`` / ``skill_suggest`` / ``skill_chain`` / ``skill_load``.

The library is scored on each Skill's own declared applicability
(``applies_to``) and ``tags``, so a new Skill becomes recommendable by
describing itself rather than by editing an orchestrator table.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

CONTRACT_MIN_SCORE = 6
RECOMMENDED_MIN_SCORE = 2


def _norm(value: Any) -> str:
    return " ".join(str(value or "").lower().replace("-", " ").replace("_", " ").split())


def _terms(values: Iterable[Any]) -> tuple[str, ...]:
    rows: list[str] = []
    for value in values:
        text = _norm(value)
        if text and text not in rows:
            rows.append(text)
    return tuple(rows)


@dataclass(frozen=True)
class NodeSkillSelection:
    """Node-level selection result: tiers plus the context that produced them."""

    contract: tuple[tuple[str, str], ...] = ()
    recommended: tuple[tuple[str, str], ...] = ()
    terms: dict[str, tuple[str, ...]] = field(default_factory=dict)

    @property
    def contract_names(self) -> tuple[str, ...]:
        return tuple(name for name, _reason in self.contract)

    @property
    def recommended_names(self) -> tuple[str, ...]:
        return tuple(name for name, _reason in self.recommended)

    def signature(self) -> str:
        return "|".join(
            (
                ",".join(self.contract_names),
                ",".join(self.recommended_names),
                ",".join(self.terms.get("phase") or ()),
                ",".join(self.terms.get("agent_role") or ()),
            )
        )


def node_skill_context_terms(
    *,
    phase: str = "",
    agent_role: str = "",
    worker_kind: str = "",
    assessment: Any | None = None,
    host_run: Any | None = None,
    target_assets: Iterable[Any] = (),
    obligation_classes: Iterable[Any] = (),
) -> dict[str, tuple[str, ...]]:
    """Collect the node's stage/technology/family terms from existing state."""

    families: list[Any] = []
    technologies: list[Any] = []
    services: list[Any] = []
    if assessment is not None:
        surface = getattr(assessment, "web_surface", None)
        technologies.extend(getattr(surface, "technologies", ()) or ())
        services.extend(getattr(surface, "services", ()) or ())
        for observation in getattr(surface, "service_observations", ()) or ():
            technologies.extend(getattr(observation, "technologies", ()) or ())
            services.append(getattr(observation, "service", ""))
        for finding in getattr(assessment, "candidate_findings", ()) or ():
            families.append(getattr(finding, "category", ""))
    handoff = getattr(host_run, "handoff", None) if host_run is not None else None
    target = getattr(handoff, "target", None)
    if target is not None:
        technologies.append(getattr(target, "service", ""))
        services.append(getattr(target, "service", ""))
        technologies.append(getattr(target, "framework", ""))
    for hypothesis in getattr(handoff, "hypotheses", ()) or ():
        families.append(getattr(hypothesis, "category", ""))
    for hypothesis in getattr(handoff, "asm_hypotheses", ()) or ():
        families.append(getattr(hypothesis, "category", ""))
    asset_types = []
    for asset in target_assets or ():
        asset_type = getattr(asset, "asset_type", "")
        asset_types.append(getattr(asset_type, "value", asset_type))
    return {
        "phase": _terms((phase,)),
        "agent_role": _terms((agent_role,)),
        "worker_kind": _terms((worker_kind,)),
        "vulnerability_families": _terms(families),
        # The classes the obligation ledger is actually working; kept in their own
        # bucket so the reason on a recommendation can say which of the two selected it.
        "obligation_classes": _terms(obligation_classes),
        "technologies": _terms(technologies),
        "services": _terms(services),
        "asset_types": _terms(asset_types),
    }


def select_node_skills(
    *,
    skills: Iterable[Any],
    terms: dict[str, tuple[str, ...]],
    contract_limit: int = 3,
    recommended_limit: int = 6,
) -> NodeSkillSelection:
    """Score approved Skills against the node context and split them by tier."""

    family_terms = set(terms.get("vulnerability_families") or ())
    technology_terms = set(terms.get("technologies") or ())
    service_terms = set(terms.get("services") or ())
    asset_terms = set(terms.get("asset_types") or ())
    role_terms = set(terms.get("agent_role") or ()) | set(terms.get("worker_kind") or ())
    phase_terms = set(terms.get("phase") or ())
    # The obligations this run is working (C12): a Skill that declares one of those
    # classes is picked on demand for the work at hand, not only for the node's phase.
    obligation_terms = set(terms.get("obligation_classes") or ())
    # ``node_skill_context_terms`` already normalises, but callers may hand in
    # raw values (a category straight from an event, a service from a handoff):
    # normalise once here so "-" / "_" / case differences can never silently
    # drop a match.
    family_terms = {_norm(item) for item in family_terms}
    technology_terms = {_norm(item) for item in technology_terms}
    service_terms = {_norm(item) for item in service_terms}
    asset_terms = {_norm(item) for item in asset_terms}
    role_terms = {_norm(item) for item in role_terms}
    phase_terms = {_norm(item) for item in phase_terms}
    obligation_terms = {_norm(item) for item in obligation_terms}

    scored: list[tuple[int, str, str]] = []
    for skill in skills:
        applies = getattr(skill, "applies_to", None)
        skill_families = {_norm(item) for item in (getattr(applies, "vulnerability_families", ()) or ())}
        skill_technologies = {_norm(item) for item in (getattr(applies, "technologies", ()) or ())}
        skill_services = {_norm(item) for item in (getattr(applies, "services", ()) or ())}
        skill_assets = {
            _norm(getattr(item, "value", item)) for item in (getattr(applies, "asset_types", ()) or ())
        }
        score = 0
        reasons: list[str] = []
        family_hits = sorted(skill_families & family_terms)
        if family_hits:
            score += 3 * min(2, len(family_hits))
            reasons.append("class " + "/".join(family_hits[:2]))
        obligation_hits = sorted(skill_families & obligation_terms)
        if obligation_hits:
            # Heavier than a context family: this is what the ledger says is being
            # worked right now, so the Skill for it is wanted now.
            score += 6 * min(2, len(obligation_hits))
            reasons.append("obligation " + "/".join(obligation_hits[:2]))
        technology_hits = sorted(skill_technologies & technology_terms)
        if technology_hits:
            score += 3 * min(2, len(technology_hits))
            reasons.append("tech " + "/".join(technology_hits[:2]))
        service_hits = sorted(skill_services & service_terms)
        if service_hits:
            score += 2 * min(2, len(service_hits))
            reasons.append("service " + "/".join(service_hits[:2]))
        asset_hits = sorted(skill_assets & asset_terms)
        if asset_hits:
            score += 2
            reasons.append("asset " + "/".join(asset_hits[:2]))
        tags = {_norm(item) for item in (getattr(skill, "tags", ()) or ())}
        tag_hits = sorted(
            tag for tag in tags if tag and (tag in family_terms or tag in technology_terms or tag in service_terms)
        )
        if tag_hits:
            score += min(2, len(tag_hits))
            reasons.append("tag " + "/".join(tag_hits[:2]))
        if role_terms & tags:
            score += 1
            reasons.append("role tag")
        if phase_terms & tags:
            score += 1
            reasons.append("phase tag")
        if not score:
            continue
        scored.append((score, str(getattr(skill, "name", "") or ""), "; ".join(reasons[:3])))

    scored.sort(key=lambda row: (-row[0], row[1]))
    contract = tuple(
        (name, f"score {score}: {reason}") for score, name, reason in scored if score >= CONTRACT_MIN_SCORE
    )[:contract_limit]
    contract_names = {name for name, _reason in contract}
    recommended = tuple(
        (name, f"score {score}: {reason}")
        for score, name, reason in scored
        if RECOMMENDED_MIN_SCORE <= score < CONTRACT_MIN_SCORE and name not in contract_names
    )[:recommended_limit]
    return NodeSkillSelection(contract=contract, recommended=recommended, terms=dict(terms))


def render_skill_recommendations(selection: NodeSkillSelection) -> tuple[list[str], str]:
    """Render the selection as prompt lines plus the lane policy sentence."""

    lines: list[str] = []
    if selection.contract:
        lines.append(
            "Contract Skills for this node (use them as this node's methodology; "
            "state why one does not apply if you deliberately skip it): "
            + "; ".join(f"{name} ({reason})" for name, reason in selection.contract)
            + "."
        )
    if selection.recommended:
        lines.append(
            "Recommended Skills for this node (optional, cheapest to try first): "
            + "; ".join(f"{name} ({reason})" for name, reason in selection.recommended)
            + "."
        )
    policy = (
        "Skill tiers: contract (selected for this node's stage and technology stack), "
        "recommended (cheap, optional), on demand (skill_search/skill_suggest/skill_chain over the "
        "whole approved library, then skill_load for one body)."
    )
    return lines, policy
