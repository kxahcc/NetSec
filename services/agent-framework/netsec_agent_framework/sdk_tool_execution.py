from __future__ import annotations

import threading
from collections.abc import Callable, Sequence
from typing import Any, TypeVar

from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import StructuredTool
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import MessagesState
from langgraph.prebuilt import ToolNode
from pydantic import BaseModel, Field


T = TypeVar("T")
_DISPATCH_TOOL_NAME = "netsec_tool_dispatch"


class _DispatchArguments(BaseModel):
    call_id: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)


def execute_call_batch_with_tool_node(
    callbacks: Sequence[Callable[[], T]],
    *,
    max_concurrency: int,
) -> tuple[tuple[T | Exception, ...], tuple[str, ...]]:
    """Execute independent callbacks through LangGraph's ToolNode scheduler.

    Journey still owns each callback (Tool Gateway, policy, target binding,
    evidence envelopes and cancellation).  ToolNode owns the generic scheduler,
    concurrency and assistant/tool message pairing contract.  The return value
    preserves input order and reports the paired tool-call ids so a caller can
    audit message pairing without duplicating LangGraph's implementation.
    """

    if not callbacks:
        return (), ()

    outcomes: dict[str, T | Exception] = {}
    outcome_lock = threading.Lock()
    call_ids = tuple(f"netsec-batch-call-{index}" for index in range(len(callbacks)))

    def _dispatch(call_id: str, arguments: dict[str, Any]) -> dict[str, str]:
        del arguments
        try:
            index = int(call_id.rsplit("-", 1)[-1])
            result: T | Exception = callbacks[index]()
        except Exception as exc:  # noqa: BLE001 - returned to the caller per call
            result = exc
        with outcome_lock:
            outcomes[call_id] = result
        return {"call_id": call_id}

    dispatch_tool = StructuredTool.from_function(
        func=_dispatch,
        name=_DISPATCH_TOOL_NAME,
        description="Dispatch one already-authorized NetSec tool callback.",
        args_schema=_DispatchArguments,
    )
    graph = StateGraph(MessagesState)
    graph.add_node("tools", ToolNode([dispatch_tool]))
    graph.add_edge(START, "tools")
    graph.add_edge("tools", END)
    runner = graph.compile()
    response = runner.invoke(
        {
            "messages": [
                AIMessage(
                    content="",
                    tool_calls=[
                        {
                            "name": _DISPATCH_TOOL_NAME,
                            "args": {"call_id": call_id, "arguments": {}},
                            "id": call_id,
                            "type": "tool_call",
                        }
                        for call_id in call_ids
                    ],
                )
            ]
        },
        config={"max_concurrency": max(1, int(max_concurrency))},
    )
    paired_ids = tuple(
        str(message.tool_call_id)
        for message in response.get("messages", ())
        if isinstance(message, ToolMessage)
    )
    missing = [call_id for call_id in call_ids if call_id not in outcomes]
    if missing:
        raise RuntimeError(f"ToolNode did not settle calls: {missing}")
    return tuple(outcomes[call_id] for call_id in call_ids), paired_ids
