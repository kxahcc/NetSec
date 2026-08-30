"""Optional module-level subagent parallel orchestration (C-2d).

Pure functions.  They split independent workspace channels into module groups
and run a worker callback per group, then merge the results back into the
workspace journal.  No runtime/thread creation happens here unless requested;
the app can opt in behind a feature flag.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Mapping, Sequence

from .workspace_state import WorkspaceState

SubagentWorker = Callable[[str, Sequence[str]], Sequence[Mapping[str, Any]]]


def partition_channels(
    state: WorkspaceState,
    *,
    max_groups: int = 4,
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    groups: dict[str, list[str]] = {}
    for channel in state.channels.values():
        if channel.status in {"confirmed", "refuted", "degraded"}:
            continue
        category = channel.category or "other"
        groups.setdefault(category, []).append(channel.channel_id)
    ordered = sorted(groups.items(), key=lambda item: -len(item[1]))
    if max_groups and len(ordered) > max_groups:
        ordered = ordered[:max_groups]
    return tuple((category, tuple(ids)) for category, ids in ordered)


def run_subagent_batch(
    groups: Sequence[tuple[str, tuple[str, ...]]],
    worker: SubagentWorker,
    *,
    max_workers: int = 4,
) -> tuple[Mapping[str, Any], ...]:
    if not groups:
        return ()
    with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
        futures = [pool.submit(worker, category, ids) for category, ids in groups]
        return tuple(result for future in futures for result in (future.result() or ()))


def merge_subagent_results(
    state: WorkspaceState,
    results: Sequence[Mapping[str, Any]],
) -> WorkspaceState:
    for result in results:
        if not isinstance(result, Mapping):
            continue
        event_type = str(result.get("event_type") or "")
        payload = result.get("payload")
        if not event_type or not isinstance(payload, dict):
            continue
        state.journal.append({"event_type": event_type, "payload": payload})
    return state
