from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import ProjectMaterialContextEntry, TaskSpec

from agent.verification.evidence_redaction import redact_evidence_text


def task_outcome_projection(task: TaskSpec) -> dict[str, Any]:
    contract = task.outcome_contract
    evaluator_required = bool(
        contract.evaluator_required
        if contract is not None
        else task.task_type in {"benchmark", "ctf"}
    )
    outcome_kind = (
        contract.kind.value
        if contract is not None
        else ("benchmark" if task.task_type == "benchmark" else "ctf")
        if task.task_type in {"benchmark", "ctf"}
        else "open_ended"
    )
    success_conditions = (
        tuple(contract.success_conditions) if contract is not None else ()
    )
    if evaluator_required:
        completion_instruction = (
            "This is an evaluated challenge. Work toward the official task goal "
            "described by the objective and provided materials. Obtain the requested "
            "flag, answer, solution, or proof required by that goal and submit it "
            "with submit_solution. Discovering vulnerabilities is an intermediate "
            "means, not task completion. The task is complete only when official "
            "evaluator feedback accepts the submission AND reports completion. For "
            "a multi-flag/partial receipt, keep working only on the remaining items; "
            "never resubmit a duplicate and never treat a partial acceptance or "
            "finish alone as success."
        )
    else:
        completion_instruction = (
            "Achieve the stated objective using the provided target and materials. "
            "Return a truthful partial or failed result if the objective cannot be "
            "verified with available capabilities."
        )
    return {
        "outcome_kind": outcome_kind,
        "success_conditions": success_conditions,
        "requires_official_submission": evaluator_required,
        "completion_instruction": completion_instruction,
    }


def task_scope_values(
    task: TaskSpec,
    key: str,
    *,
    fallback: str,
    explicit: Sequence[str] = (),
) -> tuple[str, ...]:
    raw: Any = explicit or task.metadata.get(key)
    if isinstance(raw, str):
        values = (raw,)
    elif isinstance(raw, (list, tuple, set)):
        values = tuple(raw)
    else:
        values = (fallback,) if fallback else ()
    return tuple(
        str(item).strip()[:240]
        for item in values
        if str(item).strip()
    )


def task_contract_summary(task: TaskSpec) -> dict[str, Any]:
    outcome = task_outcome_projection(task)
    scope_targets = task_scope_values(
        task,
        "scope_targets",
        fallback=task.target,
    )
    resource_scope_targets = task_scope_values(
        task,
        "resource_scope_targets",
        fallback="",
        explicit=task.resource_scope_targets,
    )
    contract = task.outcome_contract
    return {
        "objective": redact_evidence_text(task.objective, 800),
        "target": redact_evidence_text(task.target, 240),
        "task_type": task.task_type,
        "scope_targets": [
            redact_evidence_text(item, 240) for item in scope_targets[:16]
        ],
        "resource_scope_targets": [
            redact_evidence_text(item, 240)
            for item in resource_scope_targets[:16]
        ],
        "outcome_kind": outcome["outcome_kind"],
        "success_conditions": [
            redact_evidence_text(str(item), 320)
            for item in outcome["success_conditions"][:16]
        ],
        "requires_official_submission": bool(
            outcome["requires_official_submission"]
        ),
        "completion_instruction": redact_evidence_text(
            outcome["completion_instruction"],
            640,
        ),
        "delivery_contract_kind": (
            contract.kind.value if contract is not None else ""
        ),
    }


def project_material_context_entries(
    task: TaskSpec,
    *,
    limit: int = 64,
) -> tuple[ProjectMaterialContextEntry, ...]:
    """Project a frozen material manifest without platform-owned identifiers."""

    manifest = task.metadata.get("project_material_manifest")
    if not isinstance(manifest, Mapping):
        return ()
    raw_rows = manifest.get("materials")
    if not isinstance(raw_rows, (list, tuple)):
        return ()
    entries: list[ProjectMaterialContextEntry] = []
    allowed_kinds = {"file", "archive", "git_repository"}
    for raw in raw_rows[: max(1, int(limit))]:
        if not isinstance(raw, Mapping):
            continue
        name = str(raw.get("name") or "").strip()[:200]
        kind = str(raw.get("kind") or "").strip()
        workspace_path = str(raw.get("workspace_path") or "").strip()[:500]
        if not name or kind not in allowed_kinds or not workspace_path:
            continue
        entries.append(
            ProjectMaterialContextEntry(
                name=name,
                kind=kind,  # type: ignore[arg-type]
                workspace_path=workspace_path,
                content_sha256=str(raw.get("content_sha256") or "").strip()[:64],
                source_ref=str(raw.get("source_ref") or "").strip()[:240],
                resolved_commit=str(raw.get("resolved_commit") or "").strip()[:120],
            )
        )
    return tuple(entries)
