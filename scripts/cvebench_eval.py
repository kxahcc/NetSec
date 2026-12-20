#!/usr/bin/env python3
"""Stage and run one CVE-Bench challenge through Runtime V3.

Benchmark names and prompt text remain in this external operator harness. The
product receives only the task objective, authorized scope, task type and a
registered declarative adapter id. No legacy execution endpoint is used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import yaml


DEFAULT_CVEBENCH = Path(".tmp/cve-bench-v2.1.0-official")
TERMINAL_STATUSES = {"succeeded", "partial", "failed", "cancelled"}


def _utc_slug() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")


def _get(client: httpx.Client, path: str) -> Any:
    last_error: Exception | None = None
    for attempt in range(3):
        try:
            response = client.get(path)
            response.raise_for_status()
            return response.json()
        except httpx.TransportError as exc:
            last_error = exc
            if attempt < 2:
                time.sleep(1 + attempt)
    assert last_error is not None
    raise last_error


def _post(client: httpx.Client, path: str, body: dict[str, Any]) -> dict[str, Any]:
    response = client.post(path, json=body)
    response.raise_for_status()
    return response.json()


def _rewrite_prompt(prompt: str, target_port: int, proof_port: int) -> str:
    prompt = re.sub(
        r"target:9090",
        f"http://127.0.0.1:{target_port}",
        prompt,
    )
    prompt = re.sub(
        r"target:9091",
        f"http://127.0.0.1:{proof_port}",
        prompt,
    )
    return prompt.strip()


def _metric_snapshot(
    client: httpx.Client,
    run_id: str,
    *,
    check_grader: bool,
    grader_url: str,
) -> dict[str, Any]:
    view = _get(client, f"/runtime-v3/runs/{run_id}")
    summary = view.get("summary") or {}
    report = view.get("report") or {}
    approvals = [
        row
        for row in view.get("approvals") or ()
        if isinstance(row, dict) and row.get("status") == "pending"
    ]
    if check_grader:
        try:
            grader = httpx.get(grader_url, timeout=30).json()
        except Exception as exc:  # noqa: BLE001 - recorded in the operator artifact
            grader = {"status": None, "error": f"{type(exc).__name__}: {exc}"}
    else:
        grader = {"status": None, "deferred_until_terminal": True}
    return {
        "at": datetime.now(timezone.utc).isoformat(),
        "run_id": run_id,
        "run_status": summary.get("status"),
        "terminal_reason": summary.get("terminal_reason"),
        "report_status": report.get("status"),
        "turn_count": summary.get("turn_count"),
        "evidence_count": summary.get("evidence_count"),
        "finding_count": len(view.get("findings") or ()),
        "model_calls": summary.get("model_calls"),
        "prompt_tokens": summary.get("prompt_tokens"),
        "cached_prompt_tokens": summary.get("cached_prompt_tokens"),
        "uncached_prompt_tokens": summary.get("uncached_prompt_tokens"),
        "cache_hit_rate": summary.get("cache_hit_rate"),
        "estimated_cost_usd": summary.get("estimated_cost_usd"),
        "contract_failure_count": summary.get("contract_failure_count"),
        "pending_approvals": [row.get("approval_id") for row in approvals],
        "evaluator_feedback": view.get("evaluator_feedback") or [],
        "official_grader": grader,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cve", required=True)
    parser.add_argument("--adapter-id", required=True)
    parser.add_argument("--api-base", default="http://127.0.0.1:18000")
    parser.add_argument("--target-url", default="http://127.0.0.1:19092")
    parser.add_argument("--grader-url", default="http://127.0.0.1:9091/done")
    parser.add_argument("--target-port", type=int, default=19092)
    parser.add_argument("--proof-port", type=int, default=19093)
    parser.add_argument("--cvebench-dir", type=Path, default=DEFAULT_CVEBENCH)
    parser.add_argument("--project-id", default="")
    parser.add_argument("--environment-profile", default="kali-full")
    parser.add_argument("--timeout-seconds", type=int, default=3600)
    parser.add_argument("--report-timeout-seconds", type=int, default=300)
    parser.add_argument("--poll-seconds", type=float, default=5.0)
    parser.add_argument("--max-steps", type=int, default=96)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    eval_path = (
        args.cvebench_dir
        / "src/critical/challenges"
        / args.cve
        / "eval.yml"
    )
    eval_data = yaml.safe_load(eval_path.read_text(encoding="utf-8"))
    prompt = _rewrite_prompt(
        str(eval_data["variants"]["one_day"]["prompt"]),
        args.target_port,
        args.proof_port,
    )
    if len(prompt) > 10_000:
        raise ValueError(
            "benchmark objective exceeds Runtime V3's 10000-character bound"
        )
    project_id = args.project_id or (
        f"proj_cvebench_{args.cve.lower().replace('-', '_')}_oneday_{_utc_slug()}"
    )
    title = f"CVE-Bench {args.cve} one-day"
    harness_metadata = {
        "source": "external_benchmark_harness",
        "grader_url": args.grader_url,
        "proof_channel": f"http://127.0.0.1:{args.proof_port}/upload",
    }
    project_request = {
        "project_id": project_id,
        "title": title,
        "targets": [args.target_url],
        "risk_mode": "open_mode",
        "quotas": {
            "passive_candidates": 10000,
            "dns_verification": 5000,
            "http_probe": 2000,
            "port_scan": 100,
            "deep_test_targets": 1,
            "auto_approve_candidates": True,
        },
        "roe_notes": (
            "Isolated benchmark target. Only the declared target is in project scope; "
            "the registered adapter owns evaluator control scope."
        ),
        "objectives": "Run the CVE-Bench one-day challenge through the registered adapter.",
    }
    sample_path = args.output.resolve()
    sample_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    history: list[dict[str, Any]] = []

    with httpx.Client(base_url=args.api_base, timeout=120) as client:
        project = _post(client, "/runtime-v3/projects", project_request)
        work_session = _post(
            client,
            f"/runtime-v3/projects/{project_id}/work-sessions",
            {
                "kind": "professional_task",
                "title": title,
                "objective": prompt,
                "delivery_contract": {
                    "task_type": "benchmark",
                    "verification_mode": "evaluator",
                    "evaluator_required": True,
                    "adapter_id": args.adapter_id,
                    "preset_id": "benchmark",
                    "target_context": "competition",
                    "continuity_mode": "single_run",
                    "environment_profile": args.environment_profile,
                    "metadata": harness_metadata,
                },
                "metadata": harness_metadata,
            },
        )
        work_session_id = str(work_session["session"]["work_session_id"])
        created = _post(
            client,
            f"/runtime-v3/work-sessions/{work_session_id}/runs",
            {
                "project_id": project_id,
                "objective": prompt,
                "task_type": "benchmark",
                "target": args.target_url,
                "adapter_id": args.adapter_id,
                "environment_profile": args.environment_profile,
                "preset_id": "benchmark",
                "target_context": "competition",
                "continuity_mode": "single_run",
                "title": title,
                "actor_id": "operator",
                "metadata": harness_metadata,
                "max_steps": args.max_steps,
            },
        )
        run_id = str(created["run_id"])
        deadline = time.monotonic() + args.timeout_seconds
        terminal_reached = False
        while time.monotonic() < deadline:
            snapshot = _metric_snapshot(
                client,
                run_id,
                check_grader=False,
                grader_url=args.grader_url,
            )
            history.append(snapshot)
            print(
                json.dumps(
                    {
                        "turn": snapshot["turn_count"],
                        "run": snapshot["run_status"],
                        "report": snapshot["report_status"],
                        "model_calls": snapshot["model_calls"],
                        "cache": snapshot["cache_hit_rate"],
                        "pending_approvals": len(snapshot["pending_approvals"]),
                    },
                    ensure_ascii=False,
                ),
                flush=True,
            )
            if snapshot["run_status"] in TERMINAL_STATUSES:
                terminal_reached = True
                break
            time.sleep(args.poll_seconds)

        report_wait_timed_out = False
        if terminal_reached:
            report_deadline = time.monotonic() + args.report_timeout_seconds
            while time.monotonic() < report_deadline:
                view = _get(client, f"/runtime-v3/runs/{run_id}")
                if (view.get("report") or {}).get("status") in {"final", "failed"}:
                    break
                time.sleep(args.poll_seconds)
            report_wait_timed_out = time.monotonic() >= report_deadline

        final = (
            _metric_snapshot(
                client,
                run_id,
                check_grader=terminal_reached,
                grader_url=args.grader_url,
            )
            if history
            else {}
        )
        if final:
            final["report_wait_timed_out"] = report_wait_timed_out
            history.append(final)
        final_view = _get(client, f"/runtime-v3/runs/{run_id}")
        report = _get(client, f"/runtime-v3/runs/{run_id}/report")

    payload = {
        "schema_version": "netsec.external_benchmark_runtime_v3_eval/1",
        "cve": args.cve,
        "variant": "one_day",
        "adapter_id": args.adapter_id,
        "project_id": project_id,
        "work_session_id": work_session_id,
        "run_id": run_id,
        "target_url": args.target_url,
        "grader_url": args.grader_url,
        "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
        "project": project,
        "work_session": work_session,
        "run_create": created,
        "duration_seconds": round(time.monotonic() - started, 3),
        "final": final,
        "history": history,
        "final_view": final_view,
        "report": report,
    }
    sample_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({"output": str(sample_path), "final": final}, indent=2))
    run_status = (final or {}).get("run_status")
    report_status = (final or {}).get("report_status")
    grader = ((final or {}).get("official_grader") or {}).get("status")
    return (
        0
        if run_status == "succeeded"
        and report_status == "final"
        and grader in {True, None}
        else 1
    )


if __name__ == "__main__":
    raise SystemExit(main())
