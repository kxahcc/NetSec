from __future__ import annotations

import threading
from collections.abc import Iterator
from typing import Any

from .tool_gateway import ExecutionCancellation, ExecutionCancelledError


class ExecutionCoreAlreadyActiveError(RuntimeError):
    """Raised when a second runner tries to own one workflow execution."""


class LangGraphExecutionCore:
    """Single-owner adapter around one compiled LangGraph workflow.

    The legacy task board used leases, heartbeats and retries as parallel
    execution authorities.  This core is the P5 replacement boundary: one
    workflow object has at most one active invocation, cancellation is explicit,
    and durable state remains owned by the LangGraph checkpointer.
    """

    def __init__(
        self,
        graph: Any,
        *,
        run_id: str,
        cancellation: ExecutionCancellation | None = None,
    ) -> None:
        self.graph = graph
        self.run_id = run_id
        self.cancellation = cancellation or ExecutionCancellation()
        self._lock = threading.RLock()
        self._active = False
        self._invocation_count = 0
        self._last_thread_id = ""
        self._last_error_type = ""

    @property
    def active(self) -> bool:
        with self._lock:
            return self._active

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "run_id": self.run_id,
                "active": self._active,
                "cancelled": self.cancellation.cancelled,
                "cancellation_reason": self.cancellation.reason,
                "invocation_count": self._invocation_count,
                "last_thread_id": self._last_thread_id,
                "last_error_type": self._last_error_type,
            }

    def cancel(self, reason: str = "execution_cancelled") -> None:
        self.cancellation.cancel(reason)

    def run(
        self,
        state: dict[str, Any],
        *,
        thread_id: str,
    ) -> dict[str, Any]:
        if not thread_id:
            raise ValueError("thread_id is required for durable graph execution")
        with self._lock:
            if self._active:
                raise ExecutionCoreAlreadyActiveError(
                    f"execution core {self.run_id!r} already has an active runner"
                )
            if self.cancellation.cancelled:
                raise ExecutionCancelledError(self.cancellation.reason)
            self._active = True
            self._last_thread_id = thread_id
            self._last_error_type = ""
        config = {"configurable": {"thread_id": thread_id}}
        try:
            result = self.graph.invoke(state, config=config)
        except Exception as exc:
            with self._lock:
                self._last_error_type = type(exc).__name__
            raise
        finally:
            with self._lock:
                self._active = False
                self._invocation_count += 1
        return dict(result or {})

    def stream(
        self,
        state: dict[str, Any],
        *,
        config: dict[str, Any] | None = None,
        stream_mode: str = "updates",
    ) -> Iterator[Any]:
        """Stream one owned graph execution, including interrupt-producing runs."""

        source_config = dict(config or {})
        configurable = dict(source_config.get("configurable") or {})
        thread_id = str(configurable.get("thread_id") or "")
        if not thread_id:
            raise ValueError("thread_id is required for durable graph execution")
        with self._lock:
            if self._active:
                raise ExecutionCoreAlreadyActiveError(
                    f"execution core {self.run_id!r} already has an active runner"
                )
            if self.cancellation.cancelled:
                raise ExecutionCancelledError(self.cancellation.reason)
            self._active = True
            self._last_thread_id = thread_id
            self._last_error_type = ""
        effective_config = {
            **source_config,
            "configurable": {
                **configurable,
                "thread_id": thread_id,
            },
        }
        try:
            yield from self.graph.stream(
                state,
                config=effective_config,
                stream_mode=stream_mode,
            )
        except Exception as exc:
            with self._lock:
                self._last_error_type = type(exc).__name__
            raise
        finally:
            with self._lock:
                self._active = False
                self._invocation_count += 1

    def checkpoint(self, *, thread_id: str) -> Any:
        checkpointer = getattr(self.graph, "checkpointer", None)
        if checkpointer is None:
            return None
        return checkpointer.get({"configurable": {"thread_id": thread_id}})
