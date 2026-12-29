from __future__ import annotations

import json
from pathlib import Path

from agent.kernel.deliverables import (
    MAX_REPORT_BYTES,
    missing_report_languages,
    task_requires_user_reports,
)
from agent.runtime import AgentKernel
from netsec_runtime_v3_contracts import (
    ActionKind,
    AgentAction,
    EvaluatorFeedback,
    ModelVisibleContext,
    Observation,
    RunStatus,
    TaskSpec,
    TerminationReason,
)


class _EmptyTools:
    def execute(self, run_id, step, action, task):
        del action, task
        return Observation(
            observation_id=f"obs-{run_id}-{step}-empty",
            run_id=run_id,
            step=step,
            kind="tool",
            summary="no tool fixture was needed",
        )


class _AcceptEvaluator:
    def __init__(self) -> None:
        self.calls = 0

    def submit(self, task, action, observations):
        del task, observations
        self.calls += 1
        return EvaluatorFeedback(
            status="accepted",
            message=f"accepted {action.solution}",
            score=1.0,
        )


class _ScriptedModel:
    def __init__(self, first: AgentAction, after_gate: AgentAction, workspace: Path) -> None:
        self.first = first
        self.after_gate = after_gate
        self.workspace = workspace
        self.calls = 0
        self.contexts: list[ModelVisibleContext] = []

    def decide(self, context, capabilities):
        del capabilities
        self.calls += 1
        self.contexts.append(context)
        if self.calls > 1:
            reports = self.workspace / "reports"
            reports.mkdir(parents=True, exist_ok=True)
            (reports / "challenge-writeup.zh-CN.md").write_text(
                "# 解题报告\n\n完整解题过程与验证。\n",
                encoding="utf-8",
            )
            (reports / "challenge-writeup.en-US.md").write_text(
                "# Write-up\n\nComplete solution and validation.\n",
                encoding="utf-8",
            )
            return self.after_gate
        return self.first


def test_task_requires_user_reports_for_professional_tasks() -> None:
    assert task_requires_user_reports("ctf")
    assert task_requires_user_reports("web")
    assert task_requires_user_reports("general", source_kind="professional_task")
    assert not task_requires_user_reports("general", source_kind="agent_chat")
    assert not task_requires_user_reports("general")


def test_missing_report_languages_requires_valid_bilingual_files(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "unsafe.zh-CN.md").write_text("", encoding="utf-8")
    (reports / "too-large.en-US.md").write_text(
        "x" * (MAX_REPORT_BYTES + 1),
        encoding="utf-8",
    )
    assert missing_report_languages(tmp_path) == ("zh-CN", "en-US")

    (reports / "solve.zh-CN.md").write_text("# 解题报告\n", encoding="utf-8")
    assert missing_report_languages(tmp_path) == ("en-US",)

    (reports / "solve.en-US.md").write_text("# Write-up\n", encoding="utf-8")
    assert missing_report_languages(tmp_path) == ()


def test_solution_submission_is_blocked_until_bilingual_reports_exist(tmp_path: Path) -> None:
    workspace = tmp_path / "task-ctf"
    workspace.mkdir()
    model = _ScriptedModel(
        AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="HTB{candidate}"),
        AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="HTB{candidate}"),
        workspace,
    )
    evaluator = _AcceptEvaluator()
    task = TaskSpec(
        task_id="task-ctf",
        objective="Solve the challenge and submit the accepted flag.",
        task_type="ctf",
        allowed_actions=(ActionKind.SUBMIT_SOLUTION, ActionKind.FINISH),
        metadata={"require_user_reports": True},
    )

    result = AgentKernel(
        model=model,
        tools=_EmptyTools(),
        capabilities=(),
        evaluator=evaluator,
        max_steps=6,
        workspace_directory=workspace,
    ).run(task, run_id="run-report-gate")

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == TerminationReason.EVALUATOR_ACCEPTED
    assert evaluator.calls == 1
    assert model.calls == 2
    blocked_payload = json.dumps(
        model.contexts[1].latest_observations,
        ensure_ascii=False,
    )
    assert "User report deliverables are required" in blocked_payload
    assert "reports/<semantic-name>.zh-CN.md" in blocked_payload
    assert "reports/<semantic-name>.en-US.md" in blocked_payload


def test_finish_is_blocked_until_bilingual_reports_exist(tmp_path: Path) -> None:
    workspace = tmp_path / "task-web"
    workspace.mkdir()
    model = _ScriptedModel(
        AgentAction(kind=ActionKind.FINISH, finish_reason="assessment complete"),
        AgentAction(kind=ActionKind.FINISH, finish_reason="assessment complete"),
        workspace,
    )
    task = TaskSpec(
        task_id="task-web",
        objective="Assess the authorized test application.",
        task_type="web",
        allowed_actions=(ActionKind.FINISH,),
        metadata={"require_user_reports": True},
    )

    result = AgentKernel(
        model=model,
        tools=_EmptyTools(),
        capabilities=(),
        max_steps=6,
        workspace_directory=workspace,
    ).run(task, run_id="run-finish-gate")

    assert result.status == RunStatus.PARTIAL
    assert result.reason == TerminationReason.MODEL_FINISHED
    assert model.calls == 2
    blocked_payload = json.dumps(
        model.contexts[1].latest_observations,
        ensure_ascii=False,
    )
    assert "User report deliverables are required" in blocked_payload
