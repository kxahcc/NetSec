"""Bounded streaming guard for LLM providers.

A provider stream may stall between chunks (or never finish). A single hard
wall-clock deadline bounds the whole stream: if no chunk arrives or the stream
does not complete in time, TimeoutError is raised and the caller can fall back
to a non-streamed call (which carries its own timeout). Without this, a hung
provider request would keep a worker thread blocked while the lease heartbeat
stays fresh, leaving the task running forever.
"""
from __future__ import annotations

import queue
import threading
import time
from typing import Any, Iterator, TypeVar

T = TypeVar("T")


def bounded_stream(stream: Iterator[T], timeout_seconds: float) -> Iterator[T]:
    deadline = time.monotonic() + max(1.0, float(timeout_seconds or 120.0))
    items: "queue.Queue[tuple[str, Any]]" = queue.Queue(maxsize=1)

    def _reader() -> None:
        try:
            for item in stream:
                items.put(("item", item))
            items.put(("done", None))
        except BaseException as exc:  # noqa: BLE001 - propagate through the queue
            items.put(("error", exc))

    thread = threading.Thread(target=_reader, daemon=True, name="llm-stream-guard")
    thread.start()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"LLM stream exceeded {timeout_seconds}s without finishing")
        try:
            kind, value = items.get(timeout=min(remaining, 5.0))
        except queue.Empty:
            continue
        if kind == "done":
            return
        if kind == "error":
            raise value
        yield value