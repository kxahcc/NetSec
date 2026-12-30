"""Model-visible continuation guidance reconstructed from durable resume events."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import RunEventType, TaskSpec


def resume_guidance_from_payload(payload: Mapping[str, Any]) -> str:
    extension = payload.get("budget_extension")
    if isinstance(extension, Mapping):
        previous = extension.get("previous")
        effective = extension.get("effective")
        if isinstance(previous, Mapping) and isinstance(effective, Mapping):
            changes: list[str] = []
            for key in (
                "max_steps",
                "max_cost_usd",
                "max_uncached_tokens",
                "max_total_tokens",
                "max_tool_calls",
            ):
                before = previous.get(key)
                after = effective.get(key)
                if after is not None and before != after:
                    changes.append(
                        f"{key}: "
                        + ("unlimited" if before is None else str(before))
                        + " -> "
                        + str(after)
                    )
            if changes:
                return (
                    "Operator extended the Run budget ("
                    + "; ".join(changes)
                    + "). The prior stop is lifted. Continue from the current "
                    "state and only finish again when the objective and required "
                    "reports are genuinely complete."
                )
    return (
        "Operator resumed this Run from its durable checkpoint. Continue from "
        "the current state; the previous interruption is not a completed outcome."
    )


def combine_runtime_guidance(
    resume_guidance: str,
    budget_guidance: Sequence[str],
) -> tuple[str, ...]:
    return ((resume_guidance,) if resume_guidance else ()) + tuple(budget_guidance)


class ResumeGuidanceMixin:
    def _resume_guidance_for(self, run_id: str) -> str:
        values = getattr(self, "_resume_guidance", {})
        return str(values.get(run_id, "")) if isinstance(values, Mapping) else ""

    def _budget_extension_resume_for(self, run_id: str) -> bool:
        values = getattr(self, "_budget_extension_resumes", {})
        return bool(values.get(run_id, False)) if isinstance(values, Mapping) else False

    def _consume_budget_extension_resume(self, run_id: str) -> bool:
        values = getattr(self, "_budget_extension_resumes", None)
        if not isinstance(values, dict):
            return False
        return bool(values.pop(run_id, False))

    def _record_resume_state(
        self,
        run_id: str,
        *,
        task: TaskSpec,
        existing: Sequence[Any],
        latest_state_event: Any,
        started: bool,
    ) -> None:
        resume_payload: Mapping[str, Any] | None = None
        if (
            latest_state_event is not None
            and latest_state_event.event_type is RunEventType.RUN_RESUMED
        ):
            resume_payload = latest_state_event.payload
        if not started:
            self._append_event(
                run_id,
                RunEventType.RUN_STARTED,
                {"task_id": task.task_id},
                actor="platform",
                idempotency_key="run-started",
            )
        elif (
            latest_state_event is None
            or latest_state_event.event_type is not RunEventType.RUN_RESUMED
        ):
            resume_sequence = existing[-1].sequence if existing else 0
            resumed = self._append_event(
                run_id,
                RunEventType.RUN_RESUMED,
                {"event_cursor": resume_sequence},
                actor="operator",
                idempotency_key=f"run-resumed:{resume_sequence}",
            )
            if resume_payload is None:
                resume_payload = (
                    resumed.payload
                    if resumed is not None
                    else {"event_cursor": resume_sequence}
                )
        if resume_payload is not None:
            values = getattr(self, "_resume_guidance", None)
            if not isinstance(values, dict):
                values = {}
                setattr(self, "_resume_guidance", values)
            values[run_id] = resume_guidance_from_payload(resume_payload)
            if isinstance(resume_payload.get("budget_extension"), Mapping):
                extension_resumes = getattr(self, "_budget_extension_resumes", None)
                if not isinstance(extension_resumes, dict):
                    extension_resumes = {}
                    setattr(self, "_budget_extension_resumes", extension_resumes)
                extension_resumes[run_id] = True


__all__ = [
    "ResumeGuidanceMixin",
    "combine_runtime_guidance",
    "resume_guidance_from_payload",
]
