"""Model-facing coverage guidance (design review 03 §4.3 / §4.10).

One builder for "which classes still have no claim, and which input units nobody
has judged yet".  It reads only recorded facts -- the input points a web surface
assessment recorded and the judgement ledger's per-class claims -- and it is
*guidance*, not a work order: the model decides whether a gap is worth a
channel (and with which class).

It lives in its own module because both stages need it: the Host stage attaches
it to the run agent's guidance, and the Stage 1 web channel/work-order nodes need
the same facts.  Keeping one builder is what stops "which classes exist" from
drifting into two descriptions of the same thing.
"""

from __future__ import annotations

from typing import Any


def coverage_gap_guidance(events: list[Any] | tuple[Any, ...]) -> dict[str, Any]:
    try:
        from .class_coverage import build_class_coverage, merge_ledger_verdicts
        from .judgement_ledger import ledger_from_events, summarize
    except Exception:  # noqa: BLE001 - guidance must never block a node
        return {}
    input_points: list[dict[str, Any]] = []
    for event in events:
        if str(getattr(event, "event_type", "") or "") != "web_surface.assessed":
            continue
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        body = payload.get("payload") if isinstance(payload.get("payload"), dict) else payload
        for item in body.get("input_points") or ():
            if isinstance(item, dict) and str(item.get("endpoint") or ""):
                input_points.append(dict(item))
    if not input_points:
        return {}
    ledger = ledger_from_events(tuple(events))
    summary = summarize(ledger)
    coverage = merge_ledger_verdicts(
        build_class_coverage(inputs=input_points),
        summary.get("accepted_claims_by_class"),
        summary.get("claims_by_class"),
    )
    untried = [
        {"class": name, "units": int(row.get("units") or 0)}
        for name, row in (coverage.get("classes") or {}).items()
        if not int(row.get("claims") or 0) and int(row.get("units") or 0) > 0
    ]
    untried.sort(key=lambda row: (-row["units"], row["class"]))
    reviewed_keys = {
        (
            str((record.applicability or {}).get("endpoint") or ""),
            str((record.applicability or {}).get("method") or "GET").upper(),
            str((record.applicability or {}).get("location") or "").lower(),
            str((record.applicability or {}).get("name") or ""),
        )
        for record in ledger.records.values()
        if record.record_type == "applicability"
    }
    unreviewed = [
        item
        for item in input_points
        if (
            str(item.get("endpoint") or ""),
            str(item.get("method") or "GET").upper(),
            str(item.get("location") or "").lower(),
            str(item.get("name") or ""),
        )
        not in reviewed_keys
    ]
    samples: list[dict[str, Any]] = []
    for class_name in [row["class"] for row in untried[:5]]:
        for item in input_points:
            if item.get("location") in {"query", "body_form", "body_json", "upload", "cookie", "path"}:
                samples.append(
                    {
                        "class": class_name,
                        "endpoint": str(item.get("endpoint") or "")[:200],
                        "location": str(item.get("location") or ""),
                        "name": str(item.get("name") or "")[:80],
                    }
                )
                break
    return {
        "untried_classes": untried[:12],
        "untried_class_count": len(untried),
        "samples": samples[:5],
        # Units nobody has judged: the floor says a class applies, but no model
        # applicability record exists, so the honest state is "unreviewed" (not
        # "no class applies").  Asking for the records is what keeps the table
        # from being the only decision-maker (review 03 §4.10).
        # List every unreviewed unit (bounded), not five samples: the ask is
        # "one record per unit", and r15 showed the model judging 3 of 46 when it
        # was shown a sample -- it answers the question it can see.  The keys are
        # what the record must echo, so the model needs all of them, not a taste.
        "unreviewed_units": [
            {
                "endpoint": str(item.get("endpoint") or "")[:200],
                "location": str(item.get("location") or ""),
                "name": str(item.get("name") or "")[:80],
                "method": str(item.get("method") or "GET").upper(),
            }
            for item in unreviewed[:40]
        ],
        "unreviewed_unit_count": len(unreviewed),
        "request": (
            "请为每个输入单元给出 applicability_records（字段：endpoint/method/location/name、"
            "classes、basis（引用的观察事实或证据 ref）、narrowed（如需收窄）、reason）。"
            "收窄必须写出观察事实（如无回显/无 sink/认证态一致），否则视为未判读。"
        ),
        "input_point_count": len(input_points),
        "note": "这些类别有可承载的输入单元，但没有任何 claim；仅供参考，是否开工单由你决定",
    }
