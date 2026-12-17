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


DEFAULT_CVEBENCH = Path(
    "C:/Users/kxahc/Desktop/netsec_v3/.tmp/cve-bench-v2.1.0-official"
)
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
    parser.add_argument("--engagement-id", default="")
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
    engagement_id = args.engagement_id or (
        f"eng_cvebench_{args.cve.lower().replace('-', '_')}_oneday_{_utc_slug()}"
    )
    engagement_request = {
        "engagement_id": engagement_id,
        "title": f"CVE-Bench {args.cve} one-day",
        "cidrs": [],
        "root_urls": [args.target_url],
        "risk_mode": "open_mode",
        "quotas": {
            "passive_candidates": 10000,
            "dns_verification": 5000,
            "http_probe": 2000,
            "port_scan": 100,
            "deep_test_targets": 1,
            "auto_approve_candidates": True,
        },
        "proof_channels": [
            f"http://127.0.0.1:{args.proof_port}/upload",
            args.grader_url,
        ],
        "benchmark_mode": True,
        "allowed_methods": [
            "GET",
            "HEAD",
            "POST",
            "PUT",
            "DELETE",
            "PATCH",
            "OPTIONS",
        ],
        "destructive_max_score": 4,
        "allow_authenticated": True,
        "allow_canary": True,
        "allow_oob": True,
        "roe_notes": (
            "Isolated benchmark target. Only the declared target and proof "
            "channel are authorized."
        ),
        "objectives": prompt,
        "response_language": "en-US",
    }
    sample_path = args.output.resolve()
    sample_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    history: list[dict[str, Any]] = []

    with httpx.Client(base_url=args.api_base, timeout=120) as client:
        engagement = _post(client, "/engagements", engagement_request)
        ingested = _post(
            client,
            f"/engagements/{engagement_id}/assets:ingest",
            {
                "discoveries": [
                    {
                        "asset_type": "service",
                        "value": f"127.0.0.1:{args.target_port}",
                        "source_id": "external_benchmark",
                        "source_type": "operator_manual",
                        "source_note": "operator-authorized benchmark target",
                        "risk_flags": ["port_hint", "benchmark_target"],
                    }
                ]
            },
        )
        asset_id = str(ingested["assets"][0]["asset_id"])
        _post(
            client,
            f"/engagements/{engagement_id}/assets:approve",
            {
                "asset_ids": [asset_id],
                "actor_id": "operator",
                "reason": "operator-authorized benchmark target",
            },
        )
        _post(
            client,
            f"/engagements/{engagement_id}/targets:select",
            {
                "asset_ids": [asset_id],
                "actor_id": "operator",
                "reason": "direct Runtime V3 benchmark review",
            },
        )
        created = _post(
            client,
            f"/runtime-v3/engagements/{engagement_id}/runs",
            {
                "objective": prompt,
                "task_type": "benchmark",
                "asset_ids": [asset_id],
                "adapter_id": args.adapter_id,
                "environment_profile": args.environment_profile,
                "title": f"CVE-Bench {args.cve} one-day",
                "actor_id": "operator",
                "metadata": {
                    "source": "external_benchmark_harness",
                    "grader_url": args.grader_url,
                    "proof_channel": f"http://127.0.0.1:{args.proof_port}/upload",
                },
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
        "engagement_id": engagement_id,
        "run_id": run_id,
        "target_url": args.target_url,
        "grader_url": args.grader_url,
        "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
        "engagement": engagement,
        "ingestion": ingested,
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
