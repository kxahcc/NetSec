"""Small, pure guidance helpers for the dynamic context tail."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from netsec_runtime_v3_contracts import (
    ActionKind,
    AdapterTargetMode,
    Observation,
    TaskSpec,
)

from agent.runtime.task_context_projection import task_scope_values


def append_operational_guidance(
    guidance: Sequence[str],
    *,
    task: TaskSpec,
    recent: Sequence[Observation],
) -> tuple[str, ...]:
    """Add generic, contract-derived reminders without prescribing a workflow."""

    values = list(guidance)

    def add(message: str) -> None:
        if message not in values:
            values.append(message)

    add(
        "Use the platform workspace layout: inputs/ holds platform-frozen project "
        "materials, while task-package files remain at their declared workspace-root "
        "relative paths; both are read-only inputs. work/ is for disposable scripts, "
        "downloads and scratch files; artifacts/ is for durable referenced outputs "
        "with lowercase kebab-case paths under artifacts/<domain>/<capability>/; "
        "reports/ is for human-readable Markdown deliverables. Before submit_solution or finish for a "
        "substantive task, produce equivalent reports/<semantic-kebab-name>.zh-CN.md "
        "and reports/<semantic-kebab-name>.en-US.md with a domain-appropriate reader "
        "structure: CTF write-ups (challenge, reasoning, derivation or exploit, "
        "validation, limits), vulnerability assessments (summary, scope, method, "
        "per-finding analysis, PoC, impact, risk, remediation, limits), technical "
        "analyses (inputs, method, findings, conclusion, limits), or recon/OSINT "
        "coverage (scope, sources, surface or relationships, next steps). Write for "
        "readers with Markdown tables, fenced code and LaTeX math where useful. Do not "
        "put platform entity IDs, hashes, workspace paths, evaluator configuration, "
        "internal status enums, unbounded stdout, byte reprs or encoded blobs into "
        "reports, claims or evidence summaries; cite the artifact and write a short "
        "factual summary. Use Markdown in findings, claims and verdicts when it makes "
        "the reasoning easier to read, and wrap mathematical formulas in `$...$` so "
        "the product renders them as equations. Report a result as verified only after "
        "official acceptance reports that the submitted item is confirmed; treat the "
        "whole task as complete only when the official receipt reports completion."
    )

    if task.outcome_contract is not None and task.outcome_contract.evaluator_required:
        add(
            "Official evaluator submissions must use the platform submit_solution "
            "action. Do not call an external submit endpoint through shell, Python or "
            "raw HTTP, because terminal output is not an official receipt. Follow "
            "partial/duplicate/completion feedback from the platform and continue "
            "only the remaining work until an accepted+complete receipt is recorded."
        )

    has_network_scope = bool(str(task.target or "").strip()) or bool(
        task_scope_values(task, "scope_targets", fallback="")
    )
    if not has_network_scope:
        add(
            "No network target is declared for this task. Work only with the "
            "supplied workspace materials and local capabilities; do not probe, "
            "guess or invent a network target."
        )
    if (
        str(task.metadata.get("target_mode") or "")
        == AdapterTargetMode.DYNAMIC.value
        or task.target_lifecycle.value == "ephemeral"
    ):
        add(
            "Endpoints assigned by a dynamic target provider are valid only for "
            "that provisioned lease or generation. After stop, reset, replacement "
            "or an ambiguous timeout, discard the old endpoint and reconcile the "
            "current state through the provider's authoritative listing/status "
            "operation before reusing any address."
        )
    retryable = [
        item
        for item in recent
        if item.retryable and item.status in {"error", "unknown"}
    ]
    uncertain_external = [
        item
        for item in retryable
        if item.side_effect_possible
        or item.status == "unknown"
        or (
            getattr(item.error_code, "value", str(item.error_code or ""))
            in {"timeout", "transport_error"}
        )
    ]
    if uncertain_external:
        add(
            "An external operation may have completed even though its response "
            "was missing or unknown. Reconcile state with an authoritative read, "
            "status or list call before retrying. Retry only an idempotent operation "
            "with bounded attempts and backoff, and never keep using a stale "
            "endpoint until the provider confirms the current lease."
        )
    elif retryable:
        add(
            "Transient read-only failures may be retried with bounded backoff. "
            "If the same call still fails, change approach or use an authoritative "
            "status/list operation instead of repeating it in a tight loop."
        )
    recent_failures = [
        item for item in recent if item.status in {"blocked", "error", "unknown"}
    ]
    if len(recent_failures) >= 2:
        add(
            "If repeated failures may be caused by damage your own actions left "
            "in an isolated target or workspace, use the platform/provider reset, "
            "reprovision or cleanup path and verify readiness before continuing. "
            "Do not keep mutating an environment whose state cannot be verified."
        )
    recent_non_progress = [
        item
        for item in recent
        if item.status in {"blocked", "error", "unknown"}
        or bool(
            isinstance(item.payload, Mapping)
            and item.payload.get("cache_reused")
        )
    ]
    if len(recent_non_progress) >= 2:
        message = (
            "The recent actions did not advance the objective. Reassess the "
            "evidence and remaining budget, then change the capability or "
            "approach instead of repeating an identical call."
        )
        allowed = {str(item.value) for item in task.allowed_actions}
        if ActionKind.REFLECT.value in allowed:
            message += (
                " Use reflect to state a concise revised plan before the next "
                "action when the current hypothesis is unclear."
            )
        if ActionKind.DELEGATE.value in allowed:
            message += (
                " Use delegate for a bounded specialist subtask when additional "
                "domain depth or an independent check would close the gap."
            )
        add(message)
    return tuple(values)
