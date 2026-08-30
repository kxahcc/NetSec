"""Composition layer that wires the new runner to legacy callables (C-2c).

This module intentionally does not import ``agent_worker_runner``.  The app
layer can pass a duck-typed provider and tool runtime here; the new runner
owns the state loop, while the legacy runtime owns model/tool execution.
"""

from __future__ import annotations

from typing import Any, Mapping

from .host_runner_adapters import build_llm_callback
from .workspace_state import WorkspaceState
from .workspace_state_machine_runner import RunnerOutcome, WorkspaceStateMachineRunner


def build_runtime_tool_callback(tool_runtime: Any):
    """Wrap the legacy ``execute_model_tool_calls_batch`` interface."""

    def callback(actions, state):
        calls = tuple((action, "") for action in actions)
        outcomes = tool_runtime.execute_model_tool_calls_batch(calls) or ()
        envelopes = []
        for outcome in outcomes:
            if isinstance(outcome, BaseException):
                raise outcome
            # Legacy batch outcome is (call_record, envelope_payload, tool_message).
            if isinstance(outcome, tuple) and len(outcome) >= 2 and isinstance(outcome[1], Mapping):
                envelopes.append(outcome[1])
            elif isinstance(outcome, Mapping):
                envelopes.append(outcome)
        return envelopes

    return callback


def run_host_state_machine(
    provider: Any,
    tool_runtime: Any,
    state: WorkspaceState,
    definitions: Mapping[str, Any],
    *,
    provider_meta: Mapping[str, Any] | None = None,
    base_context: str = "",
    tools: tuple[Mapping[str, Any], ...] = (),
    event_callback: Any | None = None,
    max_turns: int = 48,
) -> RunnerOutcome:
    runner = WorkspaceStateMachineRunner(definitions)
    return runner.run(
        state,
        llm_callback=build_llm_callback(
            provider,
            provider_meta=provider_meta,
            base_context=base_context,
            tools=tools,
            max_turns=max_turns,
        ),
        tool_callback=build_runtime_tool_callback(tool_runtime),
        event_callback=event_callback,
        max_turns=max_turns,
    )
