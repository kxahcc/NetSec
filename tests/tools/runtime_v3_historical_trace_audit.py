#!/usr/bin/env python3
"""Read-only root-cause miner for historical Runtime V3 durable traces."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "control_plane"),
]

from agent.harness.harness_metrics import project_harness_metrics  # noqa: E402
from agent.runtime import (  # noqa: E402
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
)
from agent.verification.evidence_redaction import (  # noqa: E402
    redact_evidence_text,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    RunEventType,
    TargetLifecycleMode,
)


HISTORICAL_TRACE_AUDIT_SCHEMA_VERSION = (
    "netsec.runtime_v3_historical_trace_audit/1"
)
RUN_LIMIT_PER_DATABASE = 500

_WINDOWS_PATH = re.compile(
    r"[A-Za-z]:\\+(?:[^\\\r\n'\"<>]+\\+)*[^\\\r\n'\"<>]+"
)
_UNIX_PATH = re.compile(r"(?<![A-Za-z0-9:])/(?:[^/\s'\"<>]+/)*[^/\s'\"<>]+")
_HEX_ID = re.compile(r"\b[0-9a-f]{8,}\b", re.IGNORECASE)
_NUMBER = re.compile(r"\b\d+(?:\.\d+)?\b")


def _safe_text(value: Any, *, limit: int = 240) -> str:
    redacted = redact_evidence_text(
        value,
        limit=max(512, int(limit) * 2),
        preserve_flags=False,
    )
    normalized = _WINDOWS_PATH.sub("<path>", redacted)
    normalized = _UNIX_PATH.sub("<path>", normalized)
    normalized = _HEX_ID.sub("<hex>", normalized)
    normalized = _NUMBER.sub("<n>", normalized)
    normalized = " ".join(normalized.split())
    return normalized[:limit]


def _invalid_argument_class(source_capability: str, summary: str) -> str:
    if source_capability == "artifact.read" and "unknown artifact" in summary:
        return "unknown_artifact_reference"
    if "outside the workspace" in summary:
        return "workspace_path_rejected"
    if "undeclared argument" in summary:
        return "undeclared_argument"
    return _safe_text(summary) or "invalid_argument"


def _merge_keyed_counts(
    target: dict[tuple[str, ...], int],
    source: Mapping[tuple[str, ...], int],
) -> None:
    for key, count in source.items():
        target[key] = target.get(key, 0) + int(count)


def _budget_overrun_count(snapshot: Mapping[str, Any] | None) -> int:
    if not isinstance(snapshot, Mapping):
        return 0
    run = snapshot.get("run")
    if not isinstance(run, Mapping):
        return 0
    limits = run.get("limits")
    usage = run.get("usage")
    if not isinstance(limits, Mapping) or not isinstance(usage, Mapping):
        return 0
    checks = (
        ("max_cost_usd", "estimated_cost_usd"),
        ("max_total_tokens", "total_tokens"),
        ("max_uncached_tokens", "uncached_tokens"),
        ("max_tool_calls", "tool_calls"),
    )
    violations = 0
    for limit_key, usage_key in checks:
        limit = limits.get(limit_key)
        used = usage.get(usage_key)
        if (
            isinstance(limit, (int, float))
            and not isinstance(limit, bool)
            and float(limit) > 0
            and isinstance(used, (int, float))
            and not isinstance(used, bool)
            and float(used) > float(limit) + 1e-9
        ):
            violations += 1
    return violations


def _analyze_run(
    store: RuntimeV3SQLiteStore,
    run_id: str,
) -> dict[str, Any]:
    task = store.task(run_id)
    events = store.events(run_id)
    view = RuntimeV3ViewModelProjector().project(run_id, store)
    harness = project_harness_metrics(events, task)
    tool_failed: Counter[tuple[str, str]] = Counter()
    tool_failed_capabilities: dict[tuple[str, str], Counter[str]] = defaultdict(
        Counter
    )
    invalid_arguments: Counter[tuple[str, str]] = Counter()
    tool_crashed: Counter[tuple[str, str]] = Counter()
    terminal_budgets: list[Mapping[str, Any]] = []
    target_disposed_verified = False

    for event in events:
        payload = event.payload
        if event.event_type is RunEventType.TOOL_FAILED:
            invocation = payload.get("invocation")
            if not isinstance(invocation, Mapping):
                invocation = {}
            capability = str(
                payload.get("capability_id")
                or invocation.get("capability_id")
                or ""
            )
            code = str(invocation.get("error_code") or "")
            summary = _safe_text(
                invocation.get("summary") or payload.get("summary") or ""
            )
            key = (code, summary)
            tool_failed[key] += 1
            tool_failed_capabilities[key][capability] += 1
        elif event.event_type is RunEventType.OBSERVATION_RECORDED:
            raw = payload.get("observation")
            if not isinstance(raw, Mapping):
                continue
            code = str(raw.get("error_code") or "")
            capability = str(raw.get("source_capability") or "")
            summary = str(raw.get("summary") or "")
            if code == ActionErrorCode.INVALID_ARGUMENT.value:
                invalid_arguments[
                    (
                        capability,
                        _invalid_argument_class(capability, summary),
                    )
                ] += 1
            elif code == ActionErrorCode.TOOL_CRASHED.value:
                tool_crashed[(capability, _safe_text(summary))] += 1
        elif event.event_type in {
            RunEventType.RUN_FINISHED,
            RunEventType.RUN_CANCELLED,
        }:
            budget = payload.get("execution_budget")
            if isinstance(budget, Mapping):
                terminal_budgets.append(budget)
        elif event.event_type is RunEventType.TARGET_DISPOSED:
            if payload.get("cleanup_verified") is True:
                target_disposed_verified = True

    summary = view.summary
    cache = harness.cache
    cleanup_unverified = int(
        task.target_lifecycle is TargetLifecycleMode.EPHEMERAL
        and not target_disposed_verified
        and summary.status.value in {"succeeded", "partial", "failed", "cancelled"}
    )
    return {
        "run_id": run_id,
        "task_id": task.task_id,
        "task_type": task.task_type,
        "status": summary.status.value,
        "terminal_reason": (
            summary.terminal_reason.value
            if summary.terminal_reason is not None
            else ""
        ),
        "event_count": len(events),
        "model_calls": int(summary.model_calls or 0),
        "tool_calls": sum(
            event.event_type is RunEventType.TOOL_STARTED for event in events
        ),
        "tool_failed_count": sum(tool_failed.values()),
        "tool_crashed_count": sum(tool_crashed.values()),
        "invalid_argument_count": sum(invalid_arguments.values()),
        "contract_failure_count": int(summary.contract_failure_count or 0),
        "duplicate_action_count": int(summary.duplicate_action_count or 0),
        "estimated_cost_usd": round(float(summary.estimated_cost_usd or 0.0), 6),
        "cache": {
            "measured_samples": cache.measured_samples,
            "missing_telemetry_samples": cache.missing_telemetry_samples,
            "steady_state_samples": cache.steady_state_samples,
            "steady_state_prompt_tokens": cache.steady_state_prompt_tokens,
            "steady_state_cached_prompt_tokens": (
                cache.steady_state_cached_prompt_tokens
            ),
            "steady_state_cache_hit_rate": cache.steady_state_cache_hit_rate,
        },
        "budget_overrun_count": sum(
            _budget_overrun_count(snapshot) for snapshot in terminal_budgets
        ),
        "cleanup_unverified_count": cleanup_unverified,
        "issue_classes": {
            "tool_failed": [
                {
                    "error_code": code,
                    "normalized_error": normalized,
                    "count": count,
                    "capabilities": [
                        {"capability_id": capability, "count": capability_count}
                        for capability, capability_count in (
                            tool_failed_capabilities[(code, normalized)].most_common()
                        )
                    ],
                }
                for (code, normalized), count in tool_failed.most_common()
            ],
            "invalid_argument": [
                {
                    "source_capability": capability,
                    "classification": classification,
                    "count": count,
                }
                for (capability, classification), count in invalid_arguments.most_common()
            ],
            "tool_crashed": [
                {
                    "source_capability": capability,
                    "normalized_error": normalized,
                    "count": count,
                }
                for (capability, normalized), count in tool_crashed.most_common()
            ],
        },
    }


def _database_label(path: Path, roots: tuple[Path, ...]) -> str:
    resolved = path.resolve()
    for root in roots:
        try:
            return resolved.relative_to(root.resolve()).as_posix()
        except ValueError:
            continue
    return path.name


def _discover_databases(
    roots: Iterable[Path],
    databases: Iterable[Path],
) -> tuple[Path, ...]:
    resolved_roots = tuple(
        path.resolve() for path in roots if path.exists()
    )
    discovered: set[Path] = {
        path.resolve() for path in databases if path.is_file()
    }
    for root in resolved_roots:
        if root.is_file() and root.suffix.casefold() == ".sqlite3":
            discovered.add(root)
        elif root.is_dir():
            discovered.update(
                path.resolve()
                for path in root.rglob("*.sqlite3")
                if path.is_file()
            )
    return tuple(sorted(discovered))


def audit_historical_traces(
    *,
    roots: Iterable[Path] = (),
    databases: Iterable[Path] = (),
) -> dict[str, Any]:
    root_values = tuple(Path(path) for path in roots)
    database_paths = _discover_databases(root_values, databases)
    database_reports: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    aggregate_tool_failed: dict[tuple[str, str], int] = defaultdict(int)
    aggregate_tool_failed_capabilities: dict[
        tuple[str, str],
        Counter[str],
    ] = defaultdict(Counter)
    aggregate_invalid: dict[tuple[str, str], int] = defaultdict(int)
    aggregate_crashed: dict[tuple[str, str], int] = defaultdict(int)
    totals: Counter[str] = Counter()
    steady_prompt_tokens = 0
    steady_cached_prompt_tokens = 0
    steady_cache_samples = 0
    cache_missing_samples = 0
    runs_below_cache_floor = 0

    for path in database_paths:
        label = _database_label(path, root_values)
        try:
            store = RuntimeV3SQLiteStore(path, read_only=True)
            runs = store.list_runs(limit=RUN_LIMIT_PER_DATABASE)
        except Exception as exc:  # noqa: BLE001 - non-runtime DBs are skipped truthfully
            skipped.append(
                {
                    "database": label,
                    "reason": _safe_text(f"{type(exc).__name__}: {exc}"),
                }
            )
            continue
        try:
            run_reports = [
                _analyze_run(store, str(run["run_id"]))
                for run in runs
            ]
        except Exception as exc:  # noqa: BLE001 - preserve partial audit visibility
            skipped.append(
                {
                    "database": label,
                    "reason": _safe_text(f"{type(exc).__name__}: {exc}"),
                }
            )
            continue
        finally:
            store.close()
        database_reports.append(
            {
                "database": label,
                "run_count": len(run_reports),
                "run_limit_reached": len(run_reports) >= RUN_LIMIT_PER_DATABASE,
                "runs": run_reports,
            }
        )
        for run in run_reports:
            totals["run_count"] += 1
            totals["event_count"] += int(run["event_count"])
            totals["model_calls"] += int(run["model_calls"])
            totals["tool_calls"] += int(run["tool_calls"])
            totals["tool_failed_count"] += int(run["tool_failed_count"])
            totals["tool_crashed_count"] += int(run["tool_crashed_count"])
            totals["invalid_argument_count"] += int(
                run["invalid_argument_count"]
            )
            totals["contract_failure_count"] += int(
                run["contract_failure_count"]
            )
            totals["duplicate_action_count"] += int(
                run["duplicate_action_count"]
            )
            totals["budget_overrun_count"] += int(
                run["budget_overrun_count"]
            )
            totals["cleanup_unverified_count"] += int(
                run["cleanup_unverified_count"]
            )
            cache = run["cache"]
            steady_prompt_tokens += int(cache["steady_state_prompt_tokens"])
            steady_cached_prompt_tokens += int(
                cache["steady_state_cached_prompt_tokens"]
            )
            steady_cache_samples += int(cache["steady_state_samples"])
            cache_missing_samples += int(cache["missing_telemetry_samples"])
            rate = cache["steady_state_cache_hit_rate"]
            if isinstance(rate, (int, float)) and rate < 0.90 - 1e-12:
                runs_below_cache_floor += 1
            for item in run["issue_classes"]["tool_failed"]:
                key = (
                    item["error_code"],
                    item["normalized_error"],
                )
                aggregate_tool_failed[key] += int(item["count"])
                for capability in item["capabilities"]:
                    aggregate_tool_failed_capabilities[key][
                        capability["capability_id"]
                    ] += int(capability["count"])
            for item in run["issue_classes"]["invalid_argument"]:
                key = (
                    item["source_capability"],
                    item["classification"],
                )
                aggregate_invalid[key] += int(item["count"])
            for item in run["issue_classes"]["tool_crashed"]:
                key = (
                    item["source_capability"],
                    item["normalized_error"],
                )
                aggregate_crashed[key] += int(item["count"])

    aggregate_rate = (
        round(steady_cached_prompt_tokens / steady_prompt_tokens, 6)
        if steady_prompt_tokens
        else None
    )
    return {
        "schema_version": HISTORICAL_TRACE_AUDIT_SCHEMA_VERSION,
        "read_only": True,
        "run_limit_per_database": RUN_LIMIT_PER_DATABASE,
        "database_count": len(database_reports),
        "databases": database_reports,
        "skipped_databases": skipped,
        "totals": {
            **dict(sorted(totals.items())),
            "estimated_cost_usd_note": (
                "Per-run estimates are preserved in run records; aggregate "
                "cost is not a Provider invoice or billing reconciliation."
            ),
            "cache": {
                "steady_state_samples": steady_cache_samples,
                "steady_state_prompt_tokens": steady_prompt_tokens,
                "steady_state_cached_prompt_tokens": (
                    steady_cached_prompt_tokens
                ),
                "steady_state_cache_hit_rate": aggregate_rate,
                "missing_telemetry_samples": cache_missing_samples,
                "runs_below_90pct_floor": runs_below_cache_floor,
            },
            "issue_classes": {
                "tool_failed": [
                    {
                        "error_code": code,
                        "normalized_error": normalized,
                        "count": count,
                        "capabilities": [
                            {
                                "capability_id": capability,
                                "count": capability_count,
                            }
                            for capability, capability_count in (
                                aggregate_tool_failed_capabilities[
                                    (code, normalized)
                                ].most_common()
                            )
                        ],
                    }
                    for (code, normalized), count in sorted(
                        aggregate_tool_failed.items(),
                        key=lambda item: (-item[1], item[0]),
                    )
                ],
                "invalid_argument": [
                    {
                        "source_capability": capability,
                        "classification": classification,
                        "count": count,
                    }
                    for (capability, classification), count in sorted(
                        aggregate_invalid.items(),
                        key=lambda item: (-item[1], item[0]),
                    )
                ],
                "tool_crashed": [
                    {
                        "source_capability": capability,
                        "normalized_error": normalized,
                        "count": count,
                    }
                    for (capability, normalized), count in sorted(
                        aggregate_crashed.items(),
                        key=lambda item: (-item[1], item[0]),
                    )
                ],
            },
        },
    }


def _atomic_write(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    temporary.replace(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only audit of historical Runtime V3 SQLite traces. "
            "No model, network target or benchmark is invoked."
        )
    )
    parser.add_argument("--root", action="append", default=[])
    parser.add_argument("--database", action="append", default=[])
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    if not args.root and not args.database:
        parser.error("provide at least one --root or --database")
    report = audit_historical_traces(
        roots=tuple(Path(value) for value in args.root),
        databases=tuple(Path(value) for value in args.database),
    )
    if args.output:
        _atomic_write(Path(args.output), report)
    else:
        print(
            json.dumps(
                report,
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
