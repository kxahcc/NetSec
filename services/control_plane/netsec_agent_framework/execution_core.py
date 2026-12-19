from __future__ import annotations

import threading
import os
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
            event_iterator = self.graph.stream(
                state,
                config=effective_config,
                stream_mode=stream_mode,
            )
            while True:
                try:
                    event = next(event_iterator)
                except StopIteration:
                    break
                if self.cancellation.cancelled:
                    raise ExecutionCancelledError(self.cancellation.reason)
                yield event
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

    def checkpoint_id(self, *, thread_id: str | None = None) -> str:
        """Return the durable checkpoint id for this core's last graph thread.

        LangGraph's current savers return a checkpoint mapping with an ``id``
        field.  Older/adapted savers may return a tuple-like object with a
        ``config``; support both so the authority validates the durable fact,
        not one saver implementation's shape.
        """

        effective_thread_id = str(thread_id or self._last_thread_id or "").strip()
        if not effective_thread_id:
            return ""
        checkpoint = self.checkpoint(thread_id=effective_thread_id)
        if isinstance(checkpoint, dict):
            return str(checkpoint.get("id") or "").strip()
        config = getattr(checkpoint, "config", None)
        if isinstance(config, dict):
            configurable = config.get("configurable")
            if isinstance(configurable, dict):
                return str(configurable.get("checkpoint_id") or "").strip()
        return ""


class LangGraphExecutionCoreRegistry:
    """Process-local registry of single-owner execution cores by run id."""

    def __init__(self, *, max_cores: int | None = None) -> None:
        self._cores: dict[str, LangGraphExecutionCore] = {}
        self._lock = threading.RLock()
        configured = (
            max_cores
            if max_cores is not None
            else int(os.getenv("NETSEC_EXECUTION_CORE_RETENTION", "64"))
        )
        self._max_cores = max(1, int(configured))

    def _prune_locked(self, *, protect_run_id: str) -> None:
        """Drop inactive completed cores without ever evicting a live owner."""

        if len(self._cores) <= self._max_cores:
            return
        for run_id, core in tuple(self._cores.items()):
            if len(self._cores) <= self._max_cores:
                break
            if run_id == protect_run_id or core.active:
                continue
            self._cores.pop(run_id, None)

    def bind(
        self,
        graph: Any,
        *,
        run_id: str,
        cancellation: ExecutionCancellation | None = None,
        resume: bool = False,
    ) -> LangGraphExecutionCore:
        """Bind a freshly compiled graph to the durable run's persistent owner.

        Binding is allowed only when that run has no active runner.  A new
        request may replace the compiled graph (its node handlers close over the
        current request), but not the ownership identity.
        """

        if not run_id:
            raise ValueError("run_id is required for execution-core ownership")
        with self._lock:
            core = self._cores.get(run_id)
            if core is None:
                core = LangGraphExecutionCore(
                    graph,
                    run_id=run_id,
                    cancellation=cancellation,
                )
                self._cores[run_id] = core
                self._prune_locked(protect_run_id=run_id)
                return core
            if core.active:
                raise ExecutionCoreAlreadyActiveError(
                    f"execution core {run_id!r} already has an active runner"
                )
            if core.cancellation.cancelled and not resume:
                raise ExecutionCancelledError(core.cancellation.reason)
            core.graph = graph
            core.cancellation = cancellation or ExecutionCancellation()
            self._cores.pop(run_id, None)
            self._cores[run_id] = core
            self._prune_locked(protect_run_id=run_id)
            return core

    def status(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            core = self._cores.get(run_id)
            return core.status() if core is not None else None

    def checkpoint_id(
        self,
        run_id: str,
        *,
        thread_id: str | None = None,
    ) -> str:
        with self._lock:
            core = self._cores.get(run_id)
            return core.checkpoint_id(thread_id=thread_id) if core is not None else ""

    def cancel(self, run_id: str, reason: str = "execution_cancelled") -> bool:
        with self._lock:
            core = self._cores.get(run_id)
            if core is None:
                return False
            core.cancel(reason)
            return True
