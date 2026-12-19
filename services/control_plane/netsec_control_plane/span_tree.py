from __future__ import annotations

from typing import Any


SPAN_TREE_SCHEMA_VERSION = "netsec.span_tree/1"


def build_span_tree(events: tuple[Any, ...]) -> dict[str, Any]:
    """Derive a run -> execution -> turn -> tool span tree from events.

    Events are already the audit ledger; this projection adds explicit
    parent/child ids so the frontend can replay one round trip end-to-end
    (G48) without hand-joining event types.
    """

    runs: dict[str, dict[str, Any]] = {}
    executions: dict[str, dict[str, Any]] = {}
    turns: dict[str, dict[str, Any]] = {}
    tools: dict[str, dict[str, Any]] = {}
    execution_by_run: dict[str, str] = {}
    execution_by_run_turn: dict[tuple[str, int], str] = {}
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        event_run_id = _identity(
            getattr(event, "run_id", "")
            or payload.get("host_run_id")
            or payload.get("run_id")
        )
        event_execution_id = _identity(payload.get("execution_id"))
        if event_run_id and event_execution_id:
            execution_by_run[event_run_id] = event_execution_id
            turn_index = _turn_index(payload.get("turn_index"))
            if turn_index is not None:
                execution_by_run_turn[(event_run_id, turn_index)] = event_execution_id
    seen_host_tool_calls: set[str] = set()
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        run_id = _identity(
            event.run_id
            or payload.get("host_run_id")
            or payload.get("run_id")
        )
        execution_id = _identity(payload.get("execution_id"))
        turn_index = _turn_index(payload.get("turn_index"))
        turn_id = f"{execution_id}:turn:{turn_index}" if execution_id and turn_index is not None else ""
        tool_call_id = str(payload.get("tool_call_id") or "")
        tool_id = str(payload.get("tool_id") or "")

        if run_id and run_id not in runs:
            runs[run_id] = _span_node(
                span_id=f"run:{run_id}",
                kind="run",
                label=run_id,
                event_ids=(event.event_id,),
                created_at=_iso(event),
                status="",
            )
        elif run_id:
            runs[run_id]["event_ids"] = (*runs[run_id]["event_ids"], event.event_id)
            runs[run_id]["event_ids"] = runs[run_id]["event_ids"][-500:]

        if str(getattr(event, "event_type", "") or "") == "host.agent_turn.completed":
            host_run_id = _identity(payload.get("host_run_id") or run_id)
            host_turn_index = _turn_index(payload.get("turn_index"))
            host_execution_id = _execution_for_turn(
                host_run_id,
                host_turn_index,
                execution_by_run_turn=execution_by_run_turn,
                execution_by_run=execution_by_run,
            )
            host_turn_id = (
                f"{host_execution_id or host_run_id}:turn:{host_turn_index}"
                if host_turn_index is not None
                else ""
            )
            if host_turn_id and host_turn_id not in turns:
                turns[host_turn_id] = _span_node(
                    span_id=host_turn_id,
                    kind="turn",
                    label=f"turn {host_turn_index}",
                    parent_id=(
                        f"exec:{host_execution_id}"
                        if host_execution_id
                        else f"run:{host_run_id}"
                    ),
                    event_ids=(event.event_id,),
                    created_at=_iso(event),
                    status=str(payload.get("status") or "completed"),
                    metadata={"turn_index": host_turn_index},
                )
            elif host_turn_id:
                _append_event(turns[host_turn_id], event)

        if execution_id:
            exec_key = f"exec:{execution_id}"
            if exec_key not in executions:
                executions[exec_key] = _span_node(
                    span_id=exec_key,
                    kind="execution",
                    label=execution_id,
                    parent_id=f"run:{run_id}" if run_id else "",
                    event_ids=(event.event_id,),
                    created_at=_iso(event),
                    status="",
                )
            else:
                _append_event(executions[exec_key], event)
        if turn_id:
            if turn_id not in turns:
                turns[turn_id] = _span_node(
                    span_id=turn_id,
                    kind="turn",
                    label=f"turn {turn_index}",
                    parent_id=exec_key if execution_id else (f"run:{run_id}" if run_id else ""),
                    event_ids=(event.event_id,),
                    created_at=_iso(event),
                    status="",
                    metadata={"turn_index": turn_index},
                )
            else:
                _append_event(turns[turn_id], event)
        if tool_call_id and tool_id:
            tool_key = f"{turn_id or execution_id or run_id}:tool:{tool_call_id}"
            if tool_key not in tools:
                tools[tool_key] = _span_node(
                    span_id=tool_key,
                    kind="tool",
                    label=tool_id,
                    parent_id=turn_id or exec_key or (f"run:{run_id}" if run_id else ""),
                    event_ids=(event.event_id,),
                    created_at=_iso(event),
                    status=str(payload.get("status") or ""),
                    metadata={
                        "tool_id": tool_id,
                        "duration_ms": payload.get("duration_ms"),
                    },
                )
            else:
                _append_event(tools[tool_key], event)
                if payload.get("status"):
                    tools[tool_key]["status"] = str(payload["status"])
                if payload.get("duration_ms"):
                    tools[tool_key]["metadata"]["duration_ms"] = payload["duration_ms"]

        if str(getattr(event, "event_type", "") or "") == "host.tool_batch.completed":
            host_run_id = _identity(payload.get("host_run_id") or run_id)
            host_turn_index = _turn_index(payload.get("turn_index"))
            host_execution_id = _execution_for_turn(
                host_run_id,
                host_turn_index,
                execution_by_run_turn=execution_by_run_turn,
                execution_by_run=execution_by_run,
            )
            host_turn_id = (
                f"{host_execution_id or host_run_id}:turn:{host_turn_index}"
                if host_turn_index is not None
                else ""
            )
            for result_index, result in enumerate(
                payload.get("recent_results") or ()
            ):
                if not isinstance(result, dict):
                    continue
                host_tool_id = str(result.get("tool_id") or "")
                host_call_id = str(result.get("call_id") or "")
                if not host_tool_id or not host_call_id:
                    continue
                if host_call_id in seen_host_tool_calls:
                    continue
                seen_host_tool_calls.add(host_call_id)
                tool_key = (
                    f"{host_turn_id or host_execution_id or host_run_id}:"
                    f"tool:{host_call_id}"
                )
                tools[tool_key] = _span_node(
                    span_id=tool_key,
                    kind="tool",
                    label=host_tool_id,
                    parent_id=(
                        host_turn_id
                        or (
                            f"exec:{host_execution_id}"
                            if host_execution_id
                            else f"run:{host_run_id}"
                        )
                    ),
                    event_ids=(event.event_id,),
                    created_at=_iso(event),
                    status=str(result.get("status") or ""),
                    metadata={
                        "tool_id": host_tool_id,
                        "call_index": result_index,
                        "duration_ms": result.get("duration_ms"),
                    },
                )

    return {
        "schema_version": SPAN_TREE_SCHEMA_VERSION,
        "runs": sorted(runs.values(), key=lambda item: str(item.get("created_at") or "")),
        "executions": sorted(executions.values(), key=lambda item: str(item.get("created_at") or "")),
        "turns": sorted(turns.values(), key=lambda item: str(item.get("created_at") or "")),
        "tools": sorted(tools.values(), key=lambda item: str(item.get("created_at") or "")),
        "metrics": {
            "run_count": len(runs),
            "execution_count": len(executions),
            "turn_count": len(turns),
            "tool_count": len(tools),
        },
    }


def filter_span_tree(
    tree: dict[str, Any],
    *,
    run_id: str = "",
    execution_id: str = "",
) -> dict[str, Any]:
    """Keep only the span chain for one run and/or execution."""

    if not run_id and not execution_id:
        return tree
    runs = [item for item in tree.get("runs", ()) if not run_id or item.get("span_id") == f"run:{run_id}"]
    run_roots = {str(item.get("span_id") or "") for item in runs}
    if run_id and not runs:
        return {
            **tree,
            "runs": (),
            "executions": (),
            "turns": (),
            "tools": (),
            "metrics": {
                "run_count": 0,
                "execution_count": 0,
                "turn_count": 0,
                "tool_count": 0,
            },
        }
    executions = [
        item
        for item in tree.get("executions", ())
        if (not execution_id or item.get("span_id") == f"exec:{execution_id}")
        and (not run_roots or str(item.get("parent_id") or "") in run_roots)
    ]
    exec_roots = {str(item.get("span_id") or "") for item in executions}
    turns = [
        item
        for item in tree.get("turns", ())
        if not exec_roots or str(item.get("parent_id") or "") in exec_roots
    ]
    turn_roots = {str(item.get("span_id") or "") for item in turns}
    tools = [
        item
        for item in tree.get("tools", ())
        if not turn_roots or str(item.get("parent_id") or "") in turn_roots
    ]
    return {
        **tree,
        "runs": runs,
        "executions": executions,
        "turns": turns,
        "tools": tools,
        "metrics": {
            "run_count": len(runs),
            "execution_count": len(executions),
            "turn_count": len(turns),
            "tool_count": len(tools),
        },
    }


def _span_node(
    *,
    span_id: str,
    kind: str,
    label: str,
    parent_id: str = "",
    event_ids: tuple[str, ...],
    created_at: str,
    status: str,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "span_id": span_id,
        "kind": kind,
        "label": label,
        "parent_id": parent_id,
        "event_ids": event_ids,
        "created_at": created_at,
        "status": status,
        "metadata": metadata or {},
    }


def _append_event(node: dict[str, Any], event: Any) -> None:
    node["event_ids"] = (*node["event_ids"], event.event_id)[-500:]


def _iso(event: Any) -> str:
    value = getattr(event, "created_at", None)
    return value.isoformat() if value is not None else ""


def _identity(value: Any) -> str:
    """Return a durable id, treating serialized null sentinels as absent."""

    text = str(value or "").strip()
    return "" if text.casefold() in {"none", "null", "nil", "undefined"} else text


def _turn_index(value: Any) -> int | None:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed > 0 else None


def _execution_for_turn(
    run_id: str,
    turn_index: int | None,
    *,
    execution_by_run_turn: dict[tuple[str, int], str],
    execution_by_run: dict[str, str],
) -> str:
    if run_id and turn_index is not None:
        scoped = execution_by_run_turn.get((run_id, turn_index), "")
        if scoped:
            return scoped
    return execution_by_run.get(run_id, "")
