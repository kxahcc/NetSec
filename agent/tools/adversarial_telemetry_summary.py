"""Canonical JSONL, Suricata EVE and Zeek telemetry summarizer."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Mapping
from typing import Any


def summarize_adversarial_jsonl(
    raw: str,
    *,
    limit: int = 10_000,
) -> dict[str, Any]:
    maximum = max(1, min(int(limit), 100_000))
    events: list[dict[str, Any]] = []
    for line in raw.splitlines()[:maximum]:
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, Mapping):
            events.append(dict(event))

    def connector_name(event: Mapping[str, Any]) -> str:
        if "_path" in event or "id.orig_h" in event or "id.resp_h" in event:
            return "zeek"
        if "event_type" in event and any(
            key in event
            for key in ("flow_id", "src_ip", "dest_ip", "alert", "proto")
        ):
            return "suricata_eve"
        return str(
            event.get("provider")
            or event.get("service")
            or event.get("source")
            or "generic"
        )[:80]

    connector_by_event = [connector_name(event) for event in events]
    connector_counts = Counter(connector_by_event)
    provider_counts = Counter(
        str(
            event.get("provider")
            or event.get("service")
            or event.get("source")
            or connector_by_event[index]
        )[:120]
        for index, event in enumerate(events)
    )
    action_counts = Counter(
        str(
            event.get("action")
            or event.get("event")
            or event.get("eventName")
            or "unknown"
        )
        for event in events
    )
    outcome_counts = Counter(
        str(
            event.get("outcome")
            or event.get("result")
            or event.get("status")
            or "unknown"
        )
        for event in events
    )
    notable_tokens = {
        "error",
        "failure",
        "failed",
        "denied",
        "blocked",
        "unauthorized",
        "assume_role",
        "create_access_key",
        "delete",
    }
    detection_alerts: list[dict[str, Any]] = []
    endpoint_counts: Counter[str] = Counter()
    for index, event in enumerate(events):
        connector = connector_by_event[index]
        if connector == "suricata_eve" and str(event.get("event_type") or "") == "alert":
            alert = event.get("alert")
            alert = alert if isinstance(alert, Mapping) else {}
            detection_alerts.append(
                {
                    "connector": connector,
                    "signature": str(alert.get("signature") or "")[:500],
                    "category": str(alert.get("category") or "")[:160],
                    "severity": alert.get("severity"),
                    "src_ip": str(event.get("src_ip") or "")[:160],
                    "dest_ip": str(event.get("dest_ip") or "")[:160],
                    "protocol": str(event.get("proto") or "")[:40],
                    "src_port": event.get("src_port"),
                    "dest_port": event.get("dest_port"),
                    "flow_id": str(event.get("flow_id") or "")[:160],
                }
            )
        elif connector == "zeek" and str(event.get("_path") or "").casefold() in {
            "notice",
            "weird",
            "signature",
        }:
            detection_alerts.append(
                {
                    "connector": connector,
                    "log": str(event.get("_path") or "")[:80],
                    "signature": str(
                        event.get("msg")
                        or event.get("note")
                        or event.get("signature")
                        or ""
                    )[:500],
                    "src_ip": str(event.get("id.orig_h") or "")[:160],
                    "dest_ip": str(event.get("id.resp_h") or "")[:160],
                    "protocol": str(event.get("proto") or "")[:40],
                    "src_port": event.get("id.orig_p"),
                    "dest_port": event.get("id.resp_p"),
                }
            )
        for key in ("src_ip", "dest_ip", "id.orig_h", "id.resp_h"):
            value = str(event.get(key) or "").strip()
            if value:
                endpoint_counts[value[:200]] += 1
    notable = [
        event
        for index, event in enumerate(events)
        if (
            connector_by_event[index] in {"suricata_eve", "zeek"}
            and str(event.get("event_type") or event.get("_path") or "").casefold()
            in {"alert", "notice", "weird", "signature"}
        )
        or str(
            event.get("outcome")
            or event.get("result")
            or event.get("status")
            or ""
        ).casefold()
        in notable_tokens
        or any(
            token in str(event.get("action") or event.get("eventName") or "").casefold()
            for token in notable_tokens
        )
    ][:50]
    return {
        "kind": "adversarial_telemetry",
        "status": "ok",
        "summary": (
            f"summarized {len(events)} telemetry event(s) from "
            f"{len(connector_counts)} connector(s); "
            f"{len(detection_alerts)} alert/notice row(s)"
        ),
        "payload": {
            "event_count": len(events),
            "connectors": dict(connector_counts.most_common()),
            "providers": dict(provider_counts.most_common()),
            "actions": dict(action_counts.most_common(50)),
            "outcomes": dict(outcome_counts.most_common()),
            "detection_alerts": detection_alerts[:100],
            "network_endpoints": [
                {"value": value, "event_count": count}
                for value, count in endpoint_counts.most_common(128)
            ],
            "notable_events": notable,
            "truncated_input": len(raw.splitlines()) > maximum,
            "detection_rows_truncated": len(detection_alerts) > 100,
        },
    }


__all__ = ["summarize_adversarial_jsonl"]
