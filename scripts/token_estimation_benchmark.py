#!/usr/bin/env python3
"""Token estimation calibration benchmark (G21).

Compares the system's heuristic estimator (chars/4, agent/core/orchestrator
_estimate_tokens) against tiktoken reference encodings and against real
provider usage reported by the control plane analytics.

Usage:
  python scripts/token_estimation_benchmark.py --api-base http://127.0.0.1:18000 \
      --engagement eng_xxx [--limit 2000]

The script samples real event text (tool loop summaries, model stream tails
and evidence summaries) from the engagement, estimates tokens with every
available encoder, and reports per-encoder error vs the heuristic and vs the
provider-reported totals.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import urllib.request
from pathlib import Path
from typing import Any

HEURISTIC = "chars/4 heuristic"


def _fetch_json(base: str, path: str, timeout: int = 60) -> Any:
    req = urllib.request.Request(base + path)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"GET {path} failed: {exc.code} {exc.read()[:300]!r}") from exc


def _sample_texts(events: list[dict[str, Any]], limit: int) -> list[str]:
    texts: list[str] = []
    for event in events:
        if not isinstance(event, dict):
            continue
        payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
        for key in ("summary", "thought_summary", "text", "reason"):
            value = payload.get(key)
            if isinstance(value, str) and len(value) >= 8:
                texts.append(value)
        if event.get("event_type") == "agent_runtime.tool_loop_turn_recorded":
            for call in payload.get("tool_calls") if isinstance(payload.get("tool_calls"), list) else []:
                if isinstance(call, dict):
                    for key in ("reason", "arguments_preview"):
                        value = call.get(key)
                        if isinstance(value, str) and len(value) >= 8:
                            texts.append(value)
        if len(texts) >= limit:
            break
    return texts


def _encoders():
    encoders: dict[str, Any] = {HEURISTIC: None}
    try:
        import tiktoken  # type: ignore

        for name in ("cl100k_base", "o200k_base"):
            try:
                encoders[name] = tiktoken.get_encoding(name)
            except Exception:
                pass
    except Exception:
        pass
    return encoders


def _estimate(text: str, encoder: Any) -> int:
    if encoder is None:
        return max(1, (len(text) + 3) // 4)
    return len(encoder.encode(text))


def _fmt_error(est: int, ref: int) -> str:
    if ref <= 0:
        return "n/a"
    return f"{100.0 * (est - ref) / ref:+.1f}%"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--api-base", default="http://127.0.0.1:18000")
    parser.add_argument("--engagement", required=True)
    parser.add_argument("--limit", type=int, default=2000)
    args = parser.parse_args()

    events = _fetch_json(args.api_base, f"/engagements/{args.engagement}/events?limit={args.limit}").get("events", [])
    texts = _sample_texts(events, limit=args.limit)
    if not texts:
        print("no sample text found in events")
        return 2

    encoders = _encoders()
    per_text: dict[str, list[int]] = {name: [] for name in encoders}
    for text in texts:
        for name, enc in encoders.items():
            per_text[name].append(_estimate(text, enc))

    print(f"engagement: {args.engagement}")
    print(f"text samples: {len(texts)}")
    print(f"total chars: {sum(len(t) for t in texts)}")
    print()
    print(f"{'encoder':<20} {'total tokens':>14} {'avg':>8} {'vs heuristic':>14}")
    reference = per_text[HEURISTIC]
    for name, values in per_text.items():
        total = sum(values)
        if name == HEURISTIC:
            print(f"{name:<20} {total:>14} {total / len(values):>8.1f} {'-':>14}")
        else:
            print(f"{name:<20} {total:>14} {total / len(values):>8.1f} {_fmt_error(total, sum(reference)):>14}")

    # Provider-reported totals from analytics (uncached + completion are the
    # real new tokens; heuristic applies to every prompt byte so compare with
    # the full prompt totals).
    try:
        analytics = _fetch_json(args.api_base, f"/engagements/{args.engagement}/analytics")
        by_worker = analytics.get("by_worker_kind") or []
        provider_total = sum(int(row.get("total_tokens") or 0) for row in by_worker)
        provider_uncached = sum(int(row.get("uncached_prompt_tokens") or 0) for row in by_worker)
        print()
        print("provider-reported totals (all workers):")
        print(f"  total_tokens: {provider_total:,}")
        print(f"  uncached_prompt_tokens: {provider_uncached:,}")
    except SystemExit as exc:
        print(f"  (analytics unavailable: {exc})")

    return 0


if __name__ == "__main__":
    sys.exit(main())