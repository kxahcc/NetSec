from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any, Iterable

from netsec_runtime_v3_contracts import EvaluatorFeedback, Observation, TaskSpec


PROFESSIONAL_TASK_TYPES = frozenset({
    "ctf",
    "benchmark",
    "web",
    "api",
    "whitebox",
    "cryptography",
    "reverse",
    "forensics",
    "host",
    "recon",
    "binary",
    "pwn",
    "vulnerability_discovery",
    "exploitation",
    "pentesting",
    "end_to_end_pentesting",
    "cloud",
    "adversarial",
    "osint",
    "misc",
    "repair",
})
MAX_REPORT_BYTES = 96 * 1024
MAX_REPORT_FILES = 256
WorkspaceDirectory = str | Path | None


def should_require_user_reports(task_type: str) -> bool:
    return str(task_type or "").strip().casefold() in PROFESSIONAL_TASK_TYPES


def task_requires_user_reports(task_type: str, *, source_kind: str = "") -> bool:
    return (
        str(source_kind or "").strip().casefold() == "professional_task"
        or should_require_user_reports(task_type)
    )


def report_delivery_required(task: TaskSpec) -> bool:
    return bool(task.metadata.get("require_user_reports"))


def apply_report_delivery_default(task: TaskSpec) -> TaskSpec:
    if "require_user_reports" in task.metadata:
        return task
    if should_require_user_reports(task.task_type) or bool(
        task.metadata.get("competition")
    ):
        return task.model_copy(
            update={
                "metadata": {
                    **task.metadata,
                    "require_user_reports": True,
                }
            }
        )
    return task


def missing_report_languages(workspace_directory: WorkspaceDirectory) -> tuple[str, ...]:
    languages = ("zh-CN", "en-US")
    if not workspace_directory:
        return languages
    root = Path(workspace_directory).expanduser().resolve()
    reports = root / "reports"
    try:
        if reports.is_symlink() or not reports.is_dir():
            return languages
        found: set[str] = set()
        scanned = 0
        for path in reports.rglob("*.md"):
            scanned += 1
            if scanned > MAX_REPORT_FILES:
                break
            if path.is_symlink() or not path.is_file():
                continue
            try:
                resolved = path.resolve()
                resolved.relative_to(reports.resolve())
                size = path.stat().st_size
            except (OSError, ValueError):
                continue
            if size <= 0 or size > MAX_REPORT_BYTES:
                continue
            name = path.name.casefold()
            if name.endswith((".zh-cn.md", ".zh.md")):
                found.add("zh-CN")
            elif name.endswith((".en-us.md", ".en.md")):
                found.add("en-US")
        return tuple(language for language in languages if language not in found)
    except OSError:
        return languages


def report_delivery_feedback(missing_languages: Iterable[str]) -> str:
    missing = tuple(missing_languages)
    descriptions = []
    for language in missing:
        if language == "zh-CN":
            descriptions.append("Chinese `reports/<semantic-name>.zh-CN.md`")
        else:
            descriptions.append("English `reports/<semantic-name>.en-US.md`")
    return (
        "User report deliverables are required before submit_solution or finish. "
        "Missing: "
        + " and ".join(descriptions)
        + ". Write complete reader-facing Markdown reports under reports/ with the "
        "domain analysis, solution or exploit reasoning, validation, results and "
        "limitations. Do not include platform IDs, hashes, workspace paths or raw "
        "stdout/bytes."
    )


class ReportDeliveryMixin:
    """Thin kernel mixin that enforces bilingual user reports before completion."""

    workspace_directory: Path | None
    _deliverable_sync: Callable[[], Any] | None

    def _init_report_delivery(
        self,
        workspace_directory: WorkspaceDirectory,
        deliverable_sync: Callable[[], Any] | None,
    ) -> None:
        self.workspace_directory = (
            Path(workspace_directory).expanduser().resolve()
            if workspace_directory is not None
            else None
        )
        self._deliverable_sync = deliverable_sync

    def _block_report_delivery(
        self,
        task: TaskSpec,
        run_id: str,
        step: int,
        observations: list[Observation],
        latest_evaluator: EvaluatorFeedback | None,
    ) -> bool:
        if not report_delivery_required(task):
            return False
        missing = missing_report_languages(self.workspace_directory)
        if missing and self._deliverable_sync is not None:
            try:
                self._deliverable_sync()
            except Exception:
                pass
            missing = missing_report_languages(self.workspace_directory)
        if not missing:
            return False
        observation = Observation(
            observation_id=f"obs-{run_id}-{step}-report-delivery",
            run_id=run_id,
            step=step,
            kind="completion_blocked",
            status="blocked",
            source_capability="report_delivery",
            trust_level="platform",
            summary=report_delivery_feedback(missing),
        )
        observations.append(observation)
        self._record_observation(  # type: ignore[attr-defined]
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )
        return True


__all__ = [
    "MAX_REPORT_BYTES",
    "MAX_REPORT_FILES",
    "PROFESSIONAL_TASK_TYPES",
    "ReportDeliveryMixin",
    "apply_report_delivery_default",
    "missing_report_languages",
    "report_delivery_required",
    "report_delivery_feedback",
    "should_require_user_reports",
    "task_requires_user_reports",
    "WorkspaceDirectory",
]
