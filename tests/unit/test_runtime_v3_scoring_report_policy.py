from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "packages" / "contracts"),
]

from agent.harness.context import RuntimeV3ContextBuilder  # noqa: E402
from agent.harness.runtime_guidance import append_operational_guidance  # noqa: E402
from agent.kernel.deliverables import (  # noqa: E402
    apply_report_delivery_default,
    report_delivery_required,
)
from agent.providers.model_runtime import ProviderNativeModelCall  # noqa: E402
from netsec_runtime_v3_contracts import ActionKind, TaskSpec  # noqa: E402


class _FinishProvider:
    def __init__(self) -> None:
        self.messages: list[list[dict[str, Any]]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        **kwargs: Any,
    ) -> object:
        del kwargs
        self.messages.append(messages)
        call = {
            "id": "call-finish",
            "type": "function",
            "function": {
                "name": "finish",
                "arguments": json.dumps({"message": "complete"}),
            },
        }
        return SimpleNamespace(
            tool_calls=(call,),
            message={"content": "", "tool_calls": [call]},
            usage={"prompt_tokens": 10, "completion_tokens": 2},
        )


def _task(*, reports: bool | None, task_type: str = "benchmark") -> TaskSpec:
    metadata: dict[str, Any] = {}
    if reports is not None:
        metadata["require_user_reports"] = reports
    return TaskSpec(
        task_id="task-report-policy",
        objective="Solve the scoring fixture without unrelated deliverables.",
        task_type=task_type,
        allowed_actions=(ActionKind.FINISH,),
        metadata=metadata,
    )


def _system_prompt(task: TaskSpec) -> tuple[bool, str]:
    context = RuntimeV3ContextBuilder().build(
        run_id="run-report-policy",
        step=0,
        task=task,
        observations=(),
        capabilities=(),
    )
    provider = _FinishProvider()
    model = ProviderNativeModelCall(
        provider,
        provider_identity="fixture",
        model_identity="fixture-flash",
    )
    action = model(context, ())
    assert action["kind"] == ActionKind.FINISH.value
    return context.requires_user_reports, provider.messages[0][0]["content"]


def test_scoring_fast_path_omits_report_instructions_and_dynamic_guidance() -> None:
    task = _task(reports=False)
    guidance = append_operational_guidance((), task=task, recent=())
    joined = "\n".join(guidance)

    assert "reports/" not in joined
    assert "This task requires equivalent bilingual reports" not in joined
    requires, system = _system_prompt(task)
    assert requires is False
    for directory in ("inputs/", "work/", "artifacts/", "reports/"):
        assert directory in system
    assert "kebab-case" in system
    assert "task-package" in system
    assert "write two equivalent complete reports" not in system
    assert "reports/<semantic-kebab-name>.zh-CN.md" not in system


def test_product_delivery_path_keeps_bilingual_report_contract() -> None:
    task = _task(reports=True, task_type="ctf")
    guidance = append_operational_guidance((), task=task, recent=())
    joined = "\n".join(guidance)

    assert "This task requires equivalent bilingual reports" not in joined
    assert "reports/" not in joined
    requires, system = _system_prompt(task)
    assert requires is True
    assert "write two equivalent complete reports" in system
    assert "reports/<semantic-kebab-name>.zh-CN.md" in system


def test_report_delivery_default_preserves_explicit_scoring_opt_out() -> None:
    scoring = apply_report_delivery_default(
        _task(reports=False, task_type="ctf").model_copy(
            update={"metadata": {"competition": True, "require_user_reports": False}}
        )
    )
    assert report_delivery_required(scoring) is False

    product = apply_report_delivery_default(_task(reports=None, task_type="ctf"))
    assert report_delivery_required(product) is True

    competition_product = apply_report_delivery_default(
        _task(reports=None, task_type="general").model_copy(
            update={"metadata": {"competition": True}}
        )
    )
    assert report_delivery_required(competition_product) is True

    general = apply_report_delivery_default(_task(reports=None, task_type="general"))
    assert report_delivery_required(general) is False
