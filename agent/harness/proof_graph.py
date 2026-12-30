"""Deterministic proof-graph working memory derived from durable Run facts."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from netsec_runtime_v3_contracts import (
    EvaluatorFeedback,
    EvidenceRef,
    Observation,
    ProofBranchView,
    TaskSpec,
)

from agent.runtime.coverage_context import coverage_gap_dimensions
from agent.harness.proof_search import (
    ProofEvidenceFact,
    evaluate_proof_plan,
    latest_proof_plan,
    normalize_proof_target,
)


Redact = Callable[[str], str]
PolicyMode = Literal["legacy", "proof_graph"]

_POLICY_KEYS = frozenset(
    {
        "mode",
        "max_evidence",
        "max_observations",
        "recent_tail",
        "max_facts",
        "max_checks",
    }
)
_INTERNAL_REFERENCE = re.compile(
    r"\b(?:obs|observation|evidence|ev|claim|verdict|finding|artifact)"
    r"-[A-Za-z0-9_-]{4,}\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ProofGraphPolicy:
    mode: PolicyMode = "legacy"
    max_evidence: int = 24
    max_observations: int = 12
    recent_tail: int = 6
    max_facts: int = 8
    max_checks: int = 5


@dataclass(frozen=True)
class ProofNode:
    node_id: str
    kind: str
    summary: str
    target: str
    source_index: int
    status: str = ""
    trust_level: str = ""
    evidence_kind: str = ""
    artifact_id: str = ""
    generation: int = 0
    evidence_ref: EvidenceRef | None = None


@dataclass(frozen=True)
class ProofEdge:
    source: str
    target: str
    relation: str


@dataclass(frozen=True)
class ProofRequirement:
    key: str
    title: str
    open: bool
    check: str
    satisfied_summary: str = ""
    priority: int = 0


@dataclass(frozen=True)
class ProofGraph:
    nodes: tuple[ProofNode, ...]
    edges: tuple[ProofEdge, ...]
    requirements: tuple[ProofRequirement, ...]


@dataclass(frozen=True)
class ProofContextProjection:
    recent_observations: tuple[Observation, ...]
    evidence_refs: tuple[EvidenceRef, ...]
    open_requirements: tuple[str, ...] = ()
    verified_facts: tuple[str, ...] = ()
    next_evidence_checks: tuple[str, ...] = ()
    proof_frontier: tuple[ProofBranchView, ...] = ()
    proof_branch_count: int = 0
    proof_branch_satisfied_count: int = 0
    selection_mode: PolicyMode = "legacy"
    node_count: int = 0
    edge_count: int = 0
    open_requirement_count: int = 0
    satisfied_requirement_count: int = 0
    guidance: tuple[str, ...] = ()


def _int_value(value: Any, *, default: int, minimum: int, maximum: int) -> int | None:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < minimum or value > maximum:
        return None
    return value


def normalize_context_selection_policy(
    raw: Mapping[str, Any],
) -> dict[str, Any]:
    unknown = sorted(set(raw) - _POLICY_KEYS)
    if unknown:
        raise ValueError("context selection policy contains unknown fields")
    mode = str(raw.get("mode") or "").strip().casefold()
    if mode != "proof_graph":
        raise ValueError("context selection policy mode must be proof_graph")
    max_evidence = _int_value(
        raw.get("max_evidence"),
        default=24,
        minimum=0,
        maximum=48,
    )
    max_observations = _int_value(
        raw.get("max_observations"),
        default=12,
        minimum=1,
        maximum=64,
    )
    if max_evidence is None or max_observations is None:
        raise ValueError("context selection policy limits are invalid")
    recent_tail = _int_value(
        raw.get("recent_tail"),
        default=min(6, max_observations),
        minimum=0,
        maximum=max_observations,
    )
    max_facts = _int_value(raw.get("max_facts"), default=8, minimum=1, maximum=16)
    max_checks = _int_value(raw.get("max_checks"), default=5, minimum=1, maximum=12)
    if recent_tail is None or max_facts is None or max_checks is None:
        raise ValueError("context selection policy limits are invalid")
    return {
        "mode": "proof_graph",
        "max_evidence": max_evidence,
        "max_observations": max_observations,
        "recent_tail": recent_tail,
        "max_facts": max_facts,
        "max_checks": max_checks,
    }


def _policy_for(
    task: TaskSpec,
    *,
    evidence_limit: int,
    observation_limit: int,
) -> tuple[ProofGraphPolicy, tuple[str, ...]]:
    raw = task.metadata.get("context_selection_policy")
    if raw is None:
        return (
            ProofGraphPolicy(
                max_evidence=max(0, evidence_limit),
                max_observations=max(0, observation_limit),
                recent_tail=min(6, max(0, observation_limit)),
            ),
            (),
        )
    if not isinstance(raw, Mapping):
        return ProofGraphPolicy(), (
            "Invalid context selection policy; using legacy context selection.",
        )
    unknown = sorted(set(raw) - _POLICY_KEYS)
    if unknown:
        return ProofGraphPolicy(), (
            "Invalid context selection policy fields; using legacy context selection.",
        )
    mode = str(raw.get("mode") or "legacy").strip().casefold()
    if mode == "legacy":
        return ProofGraphPolicy(), ()
    if mode != "proof_graph":
        return ProofGraphPolicy(), (
            "Unknown context selection mode; using legacy context selection.",
        )
    try:
        normalized = normalize_context_selection_policy(raw)
    except ValueError:
        return ProofGraphPolicy(), (
            "Invalid context selection policy limits; using legacy context selection.",
        )
    evidence_cap = max(0, min(48, int(evidence_limit)))
    observation_cap = max(0, min(64, int(observation_limit)))
    return (
        ProofGraphPolicy(
            mode="proof_graph",
            max_evidence=min(int(normalized["max_evidence"]), evidence_cap),
            max_observations=min(
                int(normalized["max_observations"]), observation_cap
            ),
            recent_tail=min(
                int(normalized["recent_tail"]),
                int(normalized["max_observations"]),
                observation_cap,
            ),
            max_facts=int(normalized["max_facts"]),
            max_checks=int(normalized["max_checks"]),
        ),
        (),
    )


def _public_text(
    value: Any,
    *,
    redact: Redact,
    limit: int,
) -> str:
    text = redact(str(value or "").strip())
    text = _INTERNAL_REFERENCE.sub("internal reference", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def _generation(observation: Observation) -> int:
    raw = observation.payload.get("target_generation")
    if isinstance(raw, bool):
        return 0
    try:
        return max(0, int(raw or 0))
    except (TypeError, ValueError):
        return 0


def _trust_rank(value: str) -> int:
    return {
        "system": 5,
        "operator": 4,
        "platform": 4,
        "capability": 3,
        "target": 2,
        "model": 1,
    }.get(str(value or "").casefold(), 0)


def _add_edge(
    edges: list[ProofEdge],
    seen: set[tuple[str, str, str]],
    source: str,
    target: str,
    relation: str,
) -> None:
    key = (source, target, relation)
    if key in seen:
        return
    seen.add(key)
    edges.append(ProofEdge(source=source, target=target, relation=relation))


def _evaluator_state(
    observations: Sequence[Observation],
    latest: EvaluatorFeedback | None,
) -> tuple[str, bool, str, int | None, int | None]:
    if latest is not None:
        receipt = latest.receipt
        completion = (
            receipt.completion
            if receipt is not None
            else "complete"
            if latest.status == "accepted"
            else "unknown"
        )
        return (
            str(latest.status),
            latest.status == "accepted",
            str(completion),
            receipt.completed_count if receipt is not None else None,
            receipt.total_count if receipt is not None else None,
        )
    for observation in reversed(observations):
        if (
            observation.source_capability != "evaluator"
            and observation.kind != "evaluator"
        ):
            continue
        payload = observation.payload
        receipt = payload.get("receipt")
        receipt_map = receipt if isinstance(receipt, Mapping) else {}
        status = str(payload.get("status") or observation.status)
        accepted = bool(payload.get("accepted")) or observation.status == "ok"
        completion = str(payload.get("completion") or "unknown")
        raw_completed = receipt_map.get("completed_count")
        raw_total = receipt_map.get("total_count")
        completed = raw_completed if isinstance(raw_completed, int) else None
        total = raw_total if isinstance(raw_total, int) else None
        return status, accepted, completion, completed, total
    return "missing", False, "unknown", None, None


def _requirements_for(
    task: TaskSpec,
    observations: Sequence[Observation],
    evidence_nodes: Sequence[ProofNode],
    *,
    latest_evaluator_feedback: EvaluatorFeedback | None,
    pending_mutation_ids: Sequence[str],
) -> tuple[ProofRequirement, ...]:
    requirements: list[ProofRequirement] = []
    outcome = task.outcome_contract
    evaluator_required = bool(outcome and outcome.evaluator_required)
    evaluator_status, evaluator_accepted, completion, completed, total = (
        _evaluator_state(observations, latest_evaluator_feedback)
    )
    if evaluator_required:
        evaluator_complete = evaluator_accepted and completion == "complete"
        if evaluator_complete:
            title = "The official evaluator accepted the complete result."
            check = "Preserve the official confirmation and required deliverables."
        elif evaluator_accepted and completion == "partial":
            count = (
                f" ({completed} of {total} confirmed)"
                if completed is not None and total is not None
                else ""
            )
            title = f"Complete the official result{count}."
            check = (
                "Obtain the remaining confirmed result(s) and follow the official "
                "evaluator receipt before finishing."
            )
        elif evaluator_status == "rejected":
            title = "Obtain official evaluator acceptance for the objective."
            check = (
                "Revise the candidate result from observed evidence and submit it "
                "through the official evaluator path."
            )
        else:
            title = "Obtain official evaluator acceptance for the objective."
            check = (
                "Produce evidence-backed candidate results and submit them through "
                "the platform evaluator."
            )
        requirements.append(
            ProofRequirement(
                key="official_completion",
                title=title,
                open=not evaluator_complete,
                check=check,
                satisfied_summary=title if evaluator_complete else "",
                priority=95,
            )
        )

    if outcome is not None:
        present_kinds = {
            node.evidence_kind.casefold(): node
            for node in evidence_nodes
            if node.evidence_kind and node.status == "ok"
        }
        for index, required_kind in enumerate(outcome.required_evidence_kinds):
            normalized = str(required_kind).strip()
            if not normalized:
                continue
            supporting = present_kinds.get(normalized.casefold())
            requirements.append(
                ProofRequirement(
                    key=f"required_evidence:{index}",
                    title=(
                        f"Evidence is available for required aspect: {normalized}."
                        if supporting is not None
                        else f"Collect evidence for required aspect: {normalized}."
                    ),
                    open=supporting is None,
                    check=(
                        f"Collect an observation that directly proves {normalized}, "
                        "then bind it to evidence."
                    ),
                    satisfied_summary=(
                        supporting.summary[:180] if supporting is not None else ""
                    ),
                    priority=70,
                )
            )

    for index, gap in enumerate(coverage_gap_dimensions(task, observations)):
        label = str(gap).strip()
        if not label:
            continue
        requirements.append(
            ProofRequirement(
                key=f"coverage:{index}",
                title=f"Close coverage gap: {label}.",
                open=True,
                check=(
                    f"Produce a result kind that covers {label}, or record why it "
                    "cannot be observed in this scope."
                ),
                priority=60,
            )
        )

    if pending_mutation_ids:
        count = len({str(item) for item in pending_mutation_ids if str(item)})
        requirements.append(
            ProofRequirement(
                key="cleanup",
                title=(
                    f"Restore target state and verify cleanup for {count} pending "
                    "mutation(s)."
                ),
                open=True,
                check=(
                    "Apply the compensating action if needed, then perform a fresh "
                    "read-only readback of the same target."
                ),
                priority=100,
            )
        )

    accepted_verdict = any(
        item.kind == "verdict" and item.status == "ok" for item in observations
    )
    if not requirements and not accepted_verdict:
        requirements.append(
            ProofRequirement(
                key="general_evidence",
                title="Establish an evidence-bound result that satisfies the objective.",
                open=True,
                check=(
                    "Collect a directly observable result, bind its evidence, and "
                    "record a precise claim for independent verification."
                ),
                priority=50,
            )
        )
    return tuple(
        sorted(
            requirements,
            key=lambda item: (-item.priority, item.key),
        )
    )


def build_proof_graph(
    task: TaskSpec,
    observations: Sequence[Observation],
    *,
    latest_evaluator_feedback: EvaluatorFeedback | None = None,
    pending_mutation_ids: Sequence[str] = (),
    redact: Redact = lambda value: str(value or ""),
) -> ProofGraph:
    nodes: list[ProofNode] = []
    edges: list[ProofEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()
    evidence_nodes: dict[str, ProofNode] = {}
    evidence_positions: dict[str, int] = {}
    artifact_nodes: set[str] = set()
    finding_nodes: set[str] = set()

    for index, observation in enumerate(observations):
        observation_node = f"obs:{index}"
        nodes.append(
            ProofNode(
                node_id=observation_node,
                kind="observation",
                summary=_public_text(observation.summary, redact=redact, limit=240),
                target=_public_text(observation.target, redact=redact, limit=180),
                source_index=index,
                status=observation.status,
                trust_level=observation.trust_level,
                generation=_generation(observation),
            )
        )
        for evidence in observation.evidence_refs:
            evidence_node = f"ev:{evidence.evidence_id}"
            existing = evidence_nodes.get(evidence.evidence_id)
            if existing is None:
                node = ProofNode(
                    node_id=evidence_node,
                    kind="evidence",
                    summary=_public_text(evidence.summary, redact=redact, limit=240),
                    target=_public_text(evidence.target, redact=redact, limit=180),
                    source_index=index,
                    status=observation.status,
                    trust_level=observation.trust_level,
                    evidence_kind=str(evidence.kind or observation.kind)[:120],
                    artifact_id=(
                        evidence.artifact.artifact_id if evidence.artifact else ""
                    ),
                    generation=_generation(observation),
                    evidence_ref=evidence,
                )
                evidence_nodes[evidence.evidence_id] = node
                evidence_positions[evidence.evidence_id] = len(nodes)
                nodes.append(node)
            elif index >= existing.source_index:
                status = (
                    "ok"
                    if "ok" in {existing.status, observation.status}
                    else observation.status
                )
                trust_level = (
                    observation.trust_level
                    if _trust_rank(observation.trust_level)
                    >= _trust_rank(existing.trust_level)
                    else existing.trust_level
                )
                kind_value = str(
                    evidence.kind
                    or existing.evidence_kind
                    or observation.kind
                )[:120]
                replacement = ProofNode(
                    node_id=existing.node_id,
                    kind=existing.kind,
                    summary=_public_text(evidence.summary, redact=redact, limit=240),
                    target=_public_text(evidence.target, redact=redact, limit=180),
                    source_index=index,
                    status=status,
                    trust_level=trust_level,
                    evidence_kind=kind_value,
                    artifact_id=(
                        evidence.artifact.artifact_id
                        if evidence.artifact
                        else existing.artifact_id
                    ),
                    generation=_generation(observation),
                    evidence_ref=evidence,
                )
                evidence_nodes[evidence.evidence_id] = replacement
                nodes[evidence_positions[evidence.evidence_id]] = replacement
            _add_edge(edges, seen_edges, observation_node, evidence_node, "binds")
            artifact = evidence.artifact
            if artifact is not None:
                artifact_key = artifact.artifact_id or artifact.uri
                artifact_node = f"artifact:{artifact_key}"
                if artifact_key not in artifact_nodes:
                    artifact_nodes.add(artifact_key)
                    nodes.append(
                        ProofNode(
                            node_id=artifact_node,
                            kind="artifact",
                            summary=_public_text(
                                artifact.summary or artifact.uri,
                                redact=redact,
                                limit=200,
                            ),
                            target=_public_text(
                                artifact.uri,
                                redact=redact,
                                limit=180,
                            ),
                            source_index=index,
                            status="available",
                            trust_level=observation.trust_level,
                            artifact_id=artifact.artifact_id,
                            generation=_generation(observation),
                        )
                    )
                _add_edge(edges, seen_edges, evidence_node, artifact_node, "materializes")
        if observation.kind == "verdict" and observation.status == "ok":
            finding_id = str(observation.payload.get("canonical_finding_id") or "").strip()
            if finding_id:
                finding_node = f"finding:{finding_id}"
                if finding_id not in finding_nodes:
                    finding_nodes.add(finding_id)
                    nodes.append(
                        ProofNode(
                            node_id=finding_node,
                            kind="finding",
                            summary=_public_text(
                                observation.summary,
                                redact=redact,
                                limit=220,
                            ),
                            target=_public_text(
                                observation.target,
                                redact=redact,
                                limit=180,
                            ),
                            source_index=index,
                            status="ok",
                            trust_level="platform",
                            generation=_generation(observation),
                        )
                    )
                _add_edge(edges, seen_edges, observation_node, finding_node, "confirms")

    requirements = _requirements_for(
        task,
        observations,
        tuple(evidence_nodes.values()),
        latest_evaluator_feedback=latest_evaluator_feedback,
        pending_mutation_ids=pending_mutation_ids,
    )
    return ProofGraph(
        nodes=tuple(nodes),
        edges=tuple(edges),
        requirements=requirements,
    )


def _degree_map(edges: Sequence[ProofEdge]) -> dict[str, int]:
    degree: dict[str, int] = defaultdict(int)
    for edge in edges:
        degree[edge.source] += 1
        degree[edge.target] += 1
    return degree


def _legacy_evidence_refs(
    observations: Sequence[Observation],
    *,
    evidence_limit: int,
) -> tuple[EvidenceRef, ...]:
    selected: list[EvidenceRef] = []
    seen: set[str] = set()
    for observation in reversed(tuple(observations)):
        for evidence in reversed(observation.evidence_refs):
            if evidence.evidence_id in seen:
                continue
            seen.add(evidence.evidence_id)
            selected.append(evidence)
            if len(selected) >= evidence_limit:
                return tuple(selected)
    return tuple(selected)


def _graph_projection(
    task: TaskSpec,
    observations: Sequence[Observation],
    graph: ProofGraph,
    policy: ProofGraphPolicy,
    *,
    transcript: Sequence[Mapping[str, Any]],
    latest_evaluator_feedback: EvaluatorFeedback | None,
    pending_mutation_ids: Sequence[str],
    redact: Redact,
) -> ProofContextProjection:
    degree = _degree_map(graph.edges)
    nodes_by_kind: dict[str, list[ProofNode]] = defaultdict(list)
    for node in graph.nodes:
        nodes_by_kind[node.kind].append(node)
    evidence_nodes = nodes_by_kind.get("evidence", [])
    accepted_verdict_indexes = {
        node.source_index
        for node in nodes_by_kind.get("observation", [])
        if observations[node.source_index].kind == "verdict"
        and observations[node.source_index].status == "ok"
    }
    accepted_verdict_evidence = {
        evidence.evidence_id
        for index in accepted_verdict_indexes
        for evidence in observations[index].evidence_refs
    }
    official_evidence = {
        evidence.evidence_id
        for index, observation in enumerate(observations)
        if (observation.source_capability == "evaluator" or observation.kind == "evaluator")
        and observation.status == "ok"
        for evidence in observation.evidence_refs
    }
    required_kinds = {
        str(item).strip().casefold()
        for item in (
            task.outcome_contract.required_evidence_kinds
            if task.outcome_contract is not None
            else ()
        )
        if str(item).strip()
    }
    generations = [node.generation for node in graph.nodes if node.generation > 0]
    current_generation = max(generations, default=0)
    total_observations = max(1, len(observations))
    evidence_support: dict[str, set[int]] = defaultdict(set)
    for edge in graph.edges:
        if not (
            edge.relation == "binds"
            and edge.source.startswith("obs:")
            and edge.target.startswith("ev:")
        ):
            continue
        try:
            evidence_support[edge.target].add(int(edge.source.split(":", 1)[1]))
        except (TypeError, ValueError):
            continue

    evidence_ranked: list[tuple[int, int, str, ProofNode]] = []
    for node in evidence_nodes:
        score = 10
        evidence_id = node.node_id.split(":", 1)[1]
        if node.evidence_kind.casefold() == "official_evaluator_result":
            score += 140
        if evidence_id in official_evidence:
            score += 100
        if evidence_id in accepted_verdict_evidence:
            score += 90
        if node.evidence_kind.casefold() in required_kinds:
            score += 50
        if node.artifact_id:
            score += 6
        if node.trust_level in {"platform", "operator", "system"}:
            score += 25
        elif node.trust_level == "capability":
            score += 10
        if node.status == "ok":
            score += 8
        if current_generation and node.generation:
            score += 15 if node.generation == current_generation else -25
        score += int(20 * (node.source_index + 1) / total_observations)
        score += min(12, degree.get(node.node_id, 0) * 3)
        evidence_ranked.append((score, node.source_index, evidence_id, node))
    evidence_ranked.sort(key=lambda item: (-item[0], -item[1], item[2]))

    tail_start = max(
        0,
        len(observations) - min(policy.recent_tail, policy.max_observations),
    )
    tail_indexes = (
        set(range(tail_start, len(observations)))
        if policy.max_observations > 0
        else set()
    )
    support_slots = max(0, policy.max_observations - len(tail_indexes))
    selected_evidence_nodes: list[tuple[int, int, str, ProofNode]] = []
    selected_support: set[int] = set()
    seen_evidence_fingerprints: set[tuple[str, str, str]] = set()
    for ranked in evidence_ranked:
        if len(selected_evidence_nodes) >= policy.max_evidence:
            break
        _, _, _, node = ranked
        fingerprint = (
            node.evidence_kind.casefold(),
            normalize_proof_target(node.target),
            node.summary.casefold(),
        )
        if fingerprint in seen_evidence_fingerprints:
            continue
        supports = evidence_support.get(node.node_id) or {node.source_index}
        new_support = supports - tail_indexes - selected_support
        if policy.max_observations > 0 and len(selected_support) + len(new_support) > support_slots:
            continue
        seen_evidence_fingerprints.add(fingerprint)
        selected_evidence_nodes.append(ranked)
        selected_support.update(new_support)
    evidence_refs = tuple(
        node.evidence_ref.model_copy(
            update={
                "summary": node.summary,
                "target": node.target,
                "kind": node.evidence_kind,
            }
        )
        for _, _, _, node in selected_evidence_nodes
        if node.evidence_ref is not None
    )

    selected_indexes: set[int] = set(tail_indexes)
    selected_indexes.update(selected_support)
    if policy.max_observations <= 0:
        selected_indexes = set()
    elif len(selected_indexes) > policy.max_observations:
        selected_indexes = set(sorted(selected_indexes)[-policy.max_observations :])
    remaining = max(0, policy.max_observations - len(selected_indexes))
    candidate_scores: list[tuple[int, int]] = []
    if remaining:
        for index, observation in enumerate(observations):
            if index in selected_indexes:
                continue
            score = int(20 * (index + 1) / total_observations)
            if index in accepted_verdict_indexes:
                score += 90
            if observation.source_capability == "evaluator" or observation.kind == "evaluator":
                score += 100
            if observation.kind == "target_reset":
                score += 20
            if observation.status == "pending":
                score += 20
            if observation.status in {"error", "blocked", "unknown"} and index >= len(observations) - 20:
                score += 15
            if observation.evidence_refs:
                score += min(18, len(observation.evidence_refs) * 3)
            if observation.artifact_refs:
                score += min(8, len(observation.artifact_refs) * 2)
            if observation.trust_level in {"platform", "operator", "system"}:
                score += 15
            evidence_kinds = {
                str(item.kind).strip().casefold()
                for item in observation.evidence_refs
                if str(item.kind).strip()
            }
            if evidence_kinds & required_kinds:
                score += 20
            generation = _generation(observation)
            if current_generation and generation:
                score += 12 if generation == current_generation else -20
            candidate_scores.append((score, index))
        candidate_scores.sort(key=lambda item: (-item[0], -item[1]))
        selected_indexes.update(index for _, index in candidate_scores[:remaining])
    recent = tuple(observations[index] for index in sorted(selected_indexes))

    open_requirements = tuple(
        requirement.title
        for requirement in graph.requirements
        if requirement.open
    )
    facts: list[str] = []
    latest_verdicts = [
        node
        for node in nodes_by_kind.get("observation", [])
        if observations[node.source_index].kind == "verdict"
        and observations[node.source_index].status == "ok"
        and node.summary
    ]
    for node in sorted(latest_verdicts, key=lambda item: -item.source_index):
        facts.append(f"Verified finding: {node.summary}")
        if len(facts) >= policy.max_facts:
            break
    for requirement in graph.requirements:
        if requirement.open or not requirement.satisfied_summary:
            continue
        if requirement.satisfied_summary not in facts:
            facts.append(requirement.satisfied_summary)
        if len(facts) >= policy.max_facts:
            break
    evaluator_status, evaluator_accepted, completion, completed, total = _evaluator_state(
        observations,
        latest_evaluator_feedback,
    )
    if (
        evaluator_accepted
        and completion == "partial"
        and completed is not None
        and total is not None
        and len(facts) < policy.max_facts
    ):
        facts.insert(0, f"Official progress: {completed} of {total} result(s) confirmed.")
    evidence_kinds_ok = {
        node.evidence_kind.casefold()
        for node in graph.nodes
        if node.kind == "evidence" and node.evidence_kind and node.status == "ok"
    }
    accepted_finding = any(
        item.kind == "verdict" and item.status == "ok" for item in observations
    )
    accepted_targets = {
        normalize_proof_target(node.target)
        for node in nodes_by_kind.get("observation", [])
        if node.target
        and observations[node.source_index].kind == "verdict"
        and observations[node.source_index].status == "ok"
    }
    pending_ids = {str(item) for item in pending_mutation_ids}
    pending_targets: set[str] = set()
    for observation in observations:
        payload = observation.payload if isinstance(observation.payload, Mapping) else {}
        markers = {
            str(payload.get("mutation_id") or ""),
            str(payload.get("cleanup_for") or ""),
        }
        if observation.target and markers & pending_ids:
            pending_targets.add(normalize_proof_target(observation.target))
    evidence_facts = tuple(
        ProofEvidenceFact(
            kind=node.evidence_kind,
            target=node.target,
            generation=node.generation,
        )
        for node in graph.nodes
        if node.kind == "evidence"
        and node.status == "ok"
        and node.evidence_kind
    )
    plan, plan_guidance = latest_proof_plan(transcript)
    plan_frontier, branch_count, branch_satisfied, plan_satisfied = evaluate_proof_plan(
        plan,
        accepted_finding=accepted_finding,
        official_complete=evaluator_accepted and completion == "complete",
        cleanup_verified=not pending_mutation_ids,
        evidence_kinds_ok=evidence_kinds_ok,
        max_checks=policy.max_checks,
        redact=redact,
        accepted_targets=accepted_targets,
        pending_targets=pending_targets,
        evidence_facts=evidence_facts,
        current_generation=current_generation,
    )
    derived_frontier = tuple(
        ProofBranchView(
            label=requirement.title[:160],
            relation="and",
            status="open",
            next_check=requirement.check[:400],
        )
        for requirement in graph.requirements
        if requirement.open
    )
    frontier: list[ProofBranchView] = []
    seen_frontier: set[str] = set()
    for item in (*plan_frontier, *derived_frontier):
        key = item.label.strip().casefold()
        if not key or key in seen_frontier:
            continue
        seen_frontier.add(key)
        frontier.append(item)
        if len(frontier) >= policy.max_checks:
            break
    if plan is None:
        branch_count = len(graph.requirements)
        branch_satisfied = sum(1 for item in graph.requirements if not item.open)
    if plan_satisfied:
        plan_guidance = (
            *plan_guidance,
            "The proposed proof plan's declared signals are currently satisfied. "
            "Platform requirements and official verification still determine completion.",
        )
    if plan is None and open_requirements:
        plan_guidance = (
            *plan_guidance,
            (
                "Multiple proof obligations remain open. When plausible mechanisms "
                "compete, submit a bounded AND/OR proof_plan through reflect so the "
                "platform can rank the next verifiable branch."
            ),
        )
    verified_facts = tuple(dict.fromkeys(facts[: policy.max_facts]))
    base_checks = tuple(
        dict.fromkeys(
            requirement.check
            for requirement in graph.requirements
            if requirement.open and requirement.check
        )
    )
    next_checks = tuple(
        dict.fromkeys(
            (
                *(item.next_check for item in frontier if item.next_check),
                *base_checks,
            )
        )
    )[: policy.max_checks]
    return ProofContextProjection(
        recent_observations=recent,
        evidence_refs=evidence_refs,
        open_requirements=open_requirements[: policy.max_checks],
        verified_facts=verified_facts,
        next_evidence_checks=next_checks,
        proof_frontier=tuple(frontier),
        proof_branch_count=branch_count,
        proof_branch_satisfied_count=branch_satisfied,
        selection_mode="proof_graph",
        node_count=len(graph.nodes),
        edge_count=len(graph.edges),
        open_requirement_count=sum(item.open for item in graph.requirements),
        satisfied_requirement_count=sum(not item.open for item in graph.requirements),
        guidance=plan_guidance,
    )


def build_proof_context(
    *,
    task: TaskSpec,
    observations: Sequence[Observation],
    evidence_limit: int,
    observation_limit: int,
    latest_evaluator_feedback: EvaluatorFeedback | None = None,
    pending_mutation_ids: Sequence[str] = (),
    transcript: Sequence[Mapping[str, Any]] = (),
    redact: Redact = lambda value: str(value or ""),
) -> ProofContextProjection:
    policy, guidance = _policy_for(
        task,
        evidence_limit=evidence_limit,
        observation_limit=observation_limit,
    )
    if policy.mode != "proof_graph":
        return ProofContextProjection(
            recent_observations=tuple(observations[-max(0, observation_limit) :])
            if observation_limit > 0
            else (),
            evidence_refs=_legacy_evidence_refs(
                observations,
                evidence_limit=max(0, evidence_limit),
            ),
            guidance=guidance,
        )
    graph = build_proof_graph(
        task,
        observations,
        latest_evaluator_feedback=latest_evaluator_feedback,
        pending_mutation_ids=pending_mutation_ids,
        redact=redact,
    )
    return _graph_projection(
        task,
        observations,
        graph,
        policy,
        transcript=transcript,
        latest_evaluator_feedback=latest_evaluator_feedback,
        pending_mutation_ids=pending_mutation_ids,
        redact=redact,
    )


__all__ = [
    "ProofContextProjection",
    "ProofEdge",
    "ProofGraph",
    "ProofGraphPolicy",
    "ProofNode",
    "ProofRequirement",
    "build_proof_context",
    "build_proof_graph",
    "normalize_context_selection_policy",
]
