"""Bounded platform-verified frontier evaluation for model-proposed proof trees."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from netsec_runtime_v3_contracts import ProofBranchView, ProofPlan


Redact = Callable[[str], str]


@dataclass(frozen=True)
class ProofEvidenceFact:
    """One public, target-scoped evidence fact used to verify plan leaves."""

    kind: str
    target: str = ""
    generation: int = 0

_INTERNAL_REFERENCE = re.compile(
    r"\b(?:obs|observation|evidence|ev|claim|verdict|finding|artifact)"
    r"-[A-Za-z0-9_-]{4,}\b",
    re.IGNORECASE,
)


def _public_label(value: str, redact: Redact) -> str:
    text = redact(str(value or "").strip())
    text = _INTERNAL_REFERENCE.sub("internal reference", text)
    return re.sub(r"\s+", " ", text).strip()[:160]


def normalize_proof_target(value: str) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip()).casefold().rstrip("/")


def latest_proof_plan(
    transcript: Sequence[Mapping[str, Any]],
) -> tuple[ProofPlan | None, tuple[str, ...]]:
    invalid_seen = False
    for row in reversed(tuple(transcript)):
        if str(row.get("entry_type") or "") != "action":
            continue
        action = row.get("action")
        if not isinstance(action, Mapping) or action.get("kind") != "reflect":
            continue
        arguments = action.get("arguments")
        if not isinstance(arguments, Mapping) or not arguments.get("proof_plan"):
            continue
        try:
            return (
                ProofPlan.model_validate(arguments["proof_plan"]),
                (
                    "Ignored an invalid proof plan proposal; retained the latest "
                    "valid plan or base proof frontier.",
                )
                if invalid_seen
                else (),
            )
        except ValueError:
            invalid_seen = True
    return (
        None,
        (
            "Ignored an invalid proof plan proposal; using the base proof frontier.",
        )
        if invalid_seen
        else (),
    )


def _signal_status(
    signal: str,
    *,
    accepted_finding: bool,
    official_complete: bool,
    cleanup_verified: bool,
    evidence_kinds_ok: set[str],
    target: str = "",
    accepted_targets: set[str] | None = None,
    pending_targets: set[str] | None = None,
    evidence_facts: Sequence[ProofEvidenceFact] = (),
    current_generation: int = 0,
) -> tuple[bool, str]:
    normalized = signal.strip()
    normalized_target = normalize_proof_target(target)
    if not normalized:
        return (
            False,
            "Refine this branch into verifiable child obligations or a supported "
            "evidence signal.",
        )
    if normalized == "accepted_finding":
        matched = (
            normalized_target in (accepted_targets or set())
            if normalized_target
            else accepted_finding
        )
        return (
            matched,
            "Obtain an accepted evidence-bound finding for this proof branch.",
        )
    if normalized == "official_complete":
        return (
            official_complete,
            "Satisfy the official evaluator completion requirement for this branch.",
        )
    if normalized == "cleanup_verified":
        matched = (
            normalized_target not in (pending_targets or set())
            and (cleanup_verified or bool(pending_targets))
            if normalized_target
            else cleanup_verified
        )
        return (
            matched,
            "Restore pending target state and verify cleanup for this proof branch.",
        )
    if normalized.casefold().startswith("evidence:"):
        kind = normalized.split(":", 1)[1].strip()
        matched = False
        if normalized_target:
            matched = any(
                fact.kind.casefold() == kind.casefold()
                and normalize_proof_target(fact.target) == normalized_target
                and (
                    current_generation <= 0
                    or fact.generation <= 0
                    or fact.generation == current_generation
                )
                for fact in evidence_facts
            )
        elif evidence_facts:
            matched = any(
                fact.kind.casefold() == kind.casefold()
                and (
                    current_generation <= 0
                    or fact.generation <= 0
                    or fact.generation == current_generation
                )
                for fact in evidence_facts
            )
        else:
            matched = kind.casefold() in evidence_kinds_ok
        return (
            matched,
            f"Collect verified {kind} evidence for this proof branch.",
        )
    return False, "Replace this branch signal with a platform-verifiable signal."


def evaluate_proof_plan(
    plan: ProofPlan | None,
    *,
    accepted_finding: bool,
    official_complete: bool,
    cleanup_verified: bool,
    evidence_kinds_ok: set[str],
    max_checks: int,
    redact: Redact,
    accepted_targets: set[str] | None = None,
    pending_targets: set[str] | None = None,
    evidence_facts: Sequence[ProofEvidenceFact] = (),
    current_generation: int = 0,
) -> tuple[tuple[ProofBranchView, ...], int, int, bool]:
    if plan is None:
        return (), 0, 0, False
    by_key = {node.label.strip().casefold(): node for node in plan.nodes}
    children: dict[str, list[Any]] = defaultdict(list)
    root_key = ""
    for node in plan.nodes:
        key = node.label.strip().casefold()
        parent = node.parent.strip().casefold()
        if parent:
            children[parent].append(node)
        else:
            root_key = key
    status: dict[str, bool] = {}
    checks: dict[str, str] = {}

    def evaluate(node: Any) -> bool:
        key = node.label.strip().casefold()
        if key in status:
            return status[key]
        child_nodes = sorted(
            children.get(key, ()),
            key=lambda item: (-item.priority, item.label.casefold()),
        )
        if not child_nodes:
            ok, check = _signal_status(
                node.verification_signal,
                accepted_finding=accepted_finding,
                official_complete=official_complete,
                cleanup_verified=cleanup_verified,
                evidence_kinds_ok=evidence_kinds_ok,
                target=node.target,
                accepted_targets=accepted_targets,
                pending_targets=pending_targets,
                evidence_facts=evidence_facts,
                current_generation=current_generation,
            )
            status[key] = ok
            checks[key] = "" if ok else check
            return ok
        values = [evaluate(child) for child in child_nodes]
        ok = all(values) if node.operator == "and" else any(values)
        status[key] = ok
        checks[key] = (
            ""
            if ok
            else next(
                (
                    checks[child.label.strip().casefold()]
                    for child, child_ok in zip(child_nodes, values)
                    if not child_ok and checks[child.label.strip().casefold()]
                ),
                "Continue investigating the open child obligations of this branch.",
            )
        )
        return ok

    root_satisfied = evaluate(by_key[root_key])
    candidates: list[tuple[int, int, str, Any]] = []

    def collect(
        node: Any,
        *,
        inherited_priority: int,
        inherited_focus: bool,
        depth: int,
    ) -> None:
        key = node.label.strip().casefold()
        effective_priority = max(inherited_priority, int(node.priority))
        effective_focus = inherited_focus or bool(node.focus)
        child_nodes = children.get(key, ())
        if not child_nodes:
            if status.get(key, False):
                return
            score = (
                effective_priority
                + (100 if effective_focus else 0)
                + (20 if node.verification_signal.strip() else 0)
                - depth * 2
            )
            candidates.append((-score, depth, node.label.casefold(), node))
            return
        if node.operator == "or" and status.get(key, False):
            return
        for child in sorted(
            child_nodes,
            key=lambda item: (-item.priority, item.label.casefold()),
        ):
            collect(
                child,
                inherited_priority=effective_priority,
                inherited_focus=effective_focus,
                depth=depth + 1,
            )

    collect(
        by_key[root_key],
        inherited_priority=0,
        inherited_focus=False,
        depth=0,
    )
    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    frontier = tuple(
        ProofBranchView(
            label=_public_label(node.label, redact),
            relation="leaf",
            status="open",
            next_check=checks.get(node.label.strip().casefold(), ""),
        )
        for _, _, _, node in candidates[: max(0, max_checks)]
    )
    return frontier, len(plan.nodes), sum(status.values()), root_satisfied


__all__ = [
    "ProofEvidenceFact",
    "evaluate_proof_plan",
    "latest_proof_plan",
    "normalize_proof_target",
]
