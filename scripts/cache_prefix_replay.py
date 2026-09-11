"""Offline cache-prefix analysis for one control-plane engagement.

Reads the ``agent_runtime.model_call_*`` events of an engagement, rebuilds the
per-task call sequence, and quantifies how many prompt characters are re-sent
without cache credit because the byte prefix broke between two calls.

Why this exists: the provider only bills a prompt as cached for the byte prefix
that matches an earlier request.  A run can therefore lose caching either by
(a) genuinely appending a new turn, or (b) invalidating a block that sits
*before* the transcript, which drags the whole transcript out of cache with it.
Case (b) is invisible in aggregate hit-rate numbers, so it is measured here per
call from the ``metadata.prompt_prefix`` diagnostics the runner already emits.

This makes **no model calls** and writes nothing: it is free to run at any time.

Usage::

    python scripts/cache_prefix_replay.py \
        --engagement eng_v2d_accept_20260911_dvwa_full \
        --base-url http://127.0.0.1:8000

    python scripts/cache_prefix_replay.py --engagement <id> --json > report.json
"""

from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict

# Divergence verdicts that cost cache credit on bytes the model had already
# seen: "middle_changed" is the dangerous block-before-transcript case.
BREAK_VERDICTS = ("head_changed", "middle_changed")

PROMPT_TOKEN_KEYS = ("prompt_tokens", "input_tokens")
CACHED_TOKEN_KEYS = ("cached_tokens", "cached_input_tokens", "prompt_cache_hit_tokens")
UNCACHED_TOKEN_KEYS = ("uncached_tokens", "prompt_cache_miss_tokens")


def _first_int(mapping: dict, keys: tuple[str, ...]) -> int | None:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, (int, float)):
            return int(value)
    return None


def fetch_events(base_url: str, engagement: str, page: int = 1000) -> list[dict]:
    """Page through every event of the engagement (read-only)."""

    events: list[dict] = []
    cursor: str | None = None
    while True:
        params = {"limit": str(page)}
        if cursor:
            params["after_event_id"] = cursor
        url = (
            f"{base_url.rstrip('/')}/engagements/"
            f"{urllib.parse.quote(engagement)}/events?"
            f"{urllib.parse.urlencode(params)}"
        )
        with urllib.request.urlopen(url, timeout=60) as response:
            payload = json.loads(response.read().decode("utf-8"))
        batch = payload.get("events") or []
        if not batch:
            break
        events.extend(batch)
        cursor = batch[-1].get("event_id")
        if not payload.get("has_more") or not cursor:
            break
    return events


def collect_calls(events: list[dict]) -> list[dict]:
    calls: list[dict] = []
    seq = 0
    for event in events:
        event_type = str(event.get("event_type") or "")
        if not event_type.startswith("agent_runtime.model_call_"):
            continue
        payload = event.get("payload") or {}
        metadata = payload.get("metadata") or {}
        prefix = metadata.get("prompt_prefix")
        if not isinstance(prefix, dict):
            continue
        seq += 1
        calls.append(
            {
                "seq": seq,
                "task_id": str(payload.get("task_id") or ""),
                "turn": int(payload.get("turn_index") or 0),
                "status": event_type.rsplit("_", 1)[-1],
                "role": str(payload.get("agent_role") or ""),
                "worker_kind": str(payload.get("worker_kind") or ""),
                "prompt_chars": int(prefix.get("prompt_chars") or 0),
                "prefix_chars": int(prefix.get("prefix_chars") or 0),
                "prefix_ratio": float(prefix.get("prefix_ratio") or 0.0),
                "prev_chars": int(prefix.get("prev_prompt_chars") or 0),
                "divergence": str(prefix.get("divergence") or ""),
                "usage": payload.get("usage") or {},
            }
        )
    return calls


def _cached_chars(call: dict) -> int | None:
    """Provider-reported cache credit expressed in prompt characters."""

    usage = call["usage"]
    prompt = _first_int(usage, PROMPT_TOKEN_KEYS)
    cached = _first_int(usage, CACHED_TOKEN_KEYS)
    if cached is None and prompt is not None:
        uncached = _first_int(usage, UNCACHED_TOKEN_KEYS)
        if uncached is not None:
            cached = max(0, prompt - uncached)
    if not prompt or cached is None or not call["prompt_chars"]:
        return None
    return round(call["prompt_chars"] * cached / prompt)


def claim_boundaries(calls: list[dict]) -> list[dict]:
    """Find execution boundaries inside one task.

    A task is claimed by a short-lived worker; when the claim ends the in-process
    ``previous_prompt`` is lost, but the persisted transcript carries over.  So
    the first call of claim *n+1* should be almost a prefix-extension of the last
    call of claim *n* -- unless a volatile block sits before the transcript.
    Comparing the previous claim's final prompt with the new claim's measured
    cache credit shows exactly how much of the already-seen transcript is being
    re-billed.
    """

    by_task: dict[str, list[dict]] = defaultdict(list)
    for call in calls:
        by_task[call["task_id"] or "(unattributed)"].append(call)
    for rows in by_task.values():
        rows.sort(key=lambda row: row["seq"])

    boundaries: list[dict] = []
    for task_id, rows in by_task.items():
        previous: dict | None = None
        for row in rows:
            if row["turn"] == 1 and previous is not None:
                cached_chars = _cached_chars(row)
                if cached_chars is not None:
                    boundaries.append(
                        {
                            "task_id": task_id,
                            "role": row["role"],
                            "worker_kind": row["worker_kind"],
                            "prev_claim_final_chars": previous["prompt_chars"],
                            "new_claim_chars": row["prompt_chars"],
                            "new_claim_cached_chars": cached_chars,
                            "unrecoverable_gap_chars": max(
                                0, previous["prompt_chars"] - cached_chars
                            ),
                            "recovered_chars": min(
                                cached_chars, row["prompt_chars"]
                            ),
                        }
                    )
            previous = row
    boundaries.sort(key=lambda row: row["unrecoverable_gap_chars"], reverse=True)
    return boundaries


def analyse(calls: list[dict]) -> dict:
    by_task: dict[str, list[dict]] = defaultdict(list)
    for call in calls:
        by_task[call["task_id"] or "(unattributed)"].append(call)
    for rows in by_task.values():
        rows.sort(key=lambda row: row["turn"])

    verdicts: dict[str, int] = defaultdict(int)
    break_waste_chars = 0
    break_waste_by_role: dict[str, int] = defaultdict(int)
    adjacent_pairs = 0
    worst: list[dict] = []

    prompt_tokens = cached_tokens = 0
    for call in calls:
        usage = call["usage"]
        prompt = _first_int(usage, PROMPT_TOKEN_KEYS)
        cached = _first_int(usage, CACHED_TOKEN_KEYS)
        uncached = _first_int(usage, UNCACHED_TOKEN_KEYS)
        if prompt is not None:
            prompt_tokens += prompt
        if cached is not None:
            cached_tokens += cached
        elif prompt is not None and uncached is not None:
            cached_tokens += max(0, prompt - uncached)

    for task_id, rows in by_task.items():
        for previous, current in zip(rows, rows[1:]):
            adjacent_pairs += 1
            verdict = current["divergence"] or "unknown"
            verdicts[verdict] += 1
            if verdict not in BREAK_VERDICTS:
                continue
            wasted = max(0, current["prev_chars"] - current["prefix_chars"])
            break_waste_chars += wasted
            break_waste_by_role[current["role"] or "?"] += wasted
            worst.append(
                {
                    "task_id": task_id,
                    "role": current["role"],
                    "worker_kind": current["worker_kind"],
                    "turn": current["turn"],
                    "verdict": verdict,
                    "prefix_ratio": current["prefix_ratio"],
                    "prev_chars": current["prev_chars"],
                    "shared_chars": current["prefix_chars"],
                    "wasted_chars": wasted,
                }
            )

    worst.sort(key=lambda row: row["wasted_chars"], reverse=True)
    boundaries = claim_boundaries(calls)
    unrecoverable_chars = sum(row["unrecoverable_gap_chars"] for row in boundaries)
    hit_rate = (cached_tokens / prompt_tokens) if prompt_tokens else None
    return {
        "calls": len(calls),
        "tasks": len(by_task),
        "adjacent_pairs": adjacent_pairs,
        "verdicts": dict(sorted(verdicts.items())),
        "prefix_break_calls": verdicts.get("head_changed", 0) + verdicts.get("middle_changed", 0),
        "prefix_break_wasted_chars": break_waste_chars,
        "prefix_break_wasted_by_role": dict(
            sorted(break_waste_by_role.items(), key=lambda item: item[1], reverse=True)
        ),
        "prompt_tokens": prompt_tokens,
        "cached_tokens": cached_tokens,
        "hit_rate": round(hit_rate, 4) if hit_rate is not None else None,
        "claim_boundaries": len(boundaries),
        "claim_boundary_gap_chars": unrecoverable_chars,
        "claim_boundary_detail": boundaries,
        "worst_breaks": worst[:15],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engagement", required=True)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--json", action="store_true", help="emit raw JSON")
    parser.add_argument(
        "--calls",
        action="store_true",
        help="print every model call with its provider usage (the authoritative view)",
    )
    parser.add_argument(
        "--claims",
        action="store_true",
        help="print per-task execution boundaries and the transcript bytes re-billed",
    )
    args = parser.parse_args()

    try:
        events = fetch_events(args.base_url, args.engagement)
    except urllib.error.URLError as exc:  # pragma: no cover - operator feedback
        print(f"could not reach the control plane at {args.base_url}: {exc}", flush=True)
        return 2

    calls = collect_calls(events)
    report = analyse(calls)
    report["engagement_id"] = args.engagement
    report["total_events"] = len(events)

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    if args.claims:
        rows = report["claim_boundary_detail"]
        if not rows:
            print("no execution boundary inside any task (each task ran in one claim)")
            return 0
        print(
            f"{'role':<20} {'prev_claim_final':>16} {'new_claim':>10} "
            f"{'cached':>10} {'re-billed':>10} {'pct_lost':>9}"
        )
        for row in rows:
            lost = row["unrecoverable_gap_chars"]
            pct = lost / row["prev_claim_final_chars"] if row["prev_claim_final_chars"] else 0
            print(
                f"{row['role'][:20]:<20} {row['prev_claim_final_chars']:>16,} "
                f"{row['new_claim_chars']:>10,} {row['new_claim_cached_chars']:>10,} "
                f"{lost:>10,} {pct:>9.1%}"
            )
        print(
            f"\nboundaries={len(rows)}  total re-billed chars={report['claim_boundary_gap_chars']:,}"
        )
        return 0

    if args.calls:
        print(
            f"{'#':>3} {'role':<20} {'turn':>4} {'prompt_chars':>12} {'ratio':>6} "
            f"{'divergence':<14} {'prompt_tok':>10} {'cached_tok':>10} {'hit':>7} "
            f"{'cached_chars':>12} {'uncached_ch':>12}"
        )
        for index, call in enumerate(calls, start=1):
            usage = call["usage"]
            prompt = _first_int(usage, PROMPT_TOKEN_KEYS)
            cached = _first_int(usage, CACHED_TOKEN_KEYS)
            uncached = _first_int(usage, UNCACHED_TOKEN_KEYS)
            if cached is None and prompt is not None and uncached is not None:
                cached = max(0, prompt - uncached)
            hit = f"{cached / prompt:.1%}" if (cached is not None and prompt) else "-"
            cached_chars = uncached_chars = 0
            if prompt and cached is not None and call["prompt_chars"]:
                cached_chars = round(call["prompt_chars"] * cached / prompt)
                uncached_chars = call["prompt_chars"] - cached_chars
            print(
                f"{index:>3} {call['role'][:20]:<20} {call['turn']:>4} "
                f"{call['prompt_chars']:>12,} {call['prefix_ratio']:>6} "
                f"{call['divergence']:<14} "
                f"{(prompt if prompt is not None else 0):>10,} "
                f"{(cached if cached is not None else 0):>10,} {hit:>7} "
                f"{cached_chars:>12,} {uncached_chars:>12,}"
            )
        return 0

    print(f"engagement            : {args.engagement}")
    print(f"events / model calls  : {report['total_events']} / {report['calls']}")
    print(f"tasks (workers/claims): {report['tasks']}")
    print(f"adjacent call pairs   : {report['adjacent_pairs']}")
    print(f"verdicts              : {report['verdicts']}")
    print(f"prefix-break calls    : {report['prefix_break_calls']}")
    print(f"wasted prompt chars   : {report['prefix_break_wasted_chars']:,}")
    if report["cached_tokens"]:
        print(
            f"tokens cached/prompt  : {report['cached_tokens']:,} / "
            f"{report['prompt_tokens']:,}  (hit {report['hit_rate']:.1%})"
        )
    if report["prefix_break_wasted_by_role"]:
        print("wasted chars by role  :")
        for role, chars in report["prefix_break_wasted_by_role"].items():
            print(f"    {role or '?':<24} {chars:,}")
    if report["worst_breaks"]:
        print("worst breaks          :")
        for row in report["worst_breaks"][:8]:
            print(
                f"    {row['role'] or '?':<22} turn={row['turn']:<3} "
                f"ratio={row['prefix_ratio']:<6} wasted={row['wasted_chars']:,}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
